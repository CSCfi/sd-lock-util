"""Folder lock operation."""

import asyncio
import io
import pathlib
import typing

import aioboto3
import aiohttp
import botocore.config
import click
import crypt4gh.header
import crypt4gh.lib
import nacl.bindings
import nacl.exceptions
import nacl.public
from botocore.exceptions import ClientError

import sd_lock_utility.client
import sd_lock_utility.common
import sd_lock_utility.exceptions
import sd_lock_utility.os_client
import sd_lock_utility.s3_client
import sd_lock_utility.types


async def process_file_unlock(
    session: sd_lock_utility.types.SDAPISession,
    opts: sd_lock_utility.types.SDUnlockOptions,
    enfile: sd_lock_utility.types.SDUtilFile,
    bar: typing.Any,
) -> int:
    """Process file unlock decryption."""
    sd_lock_utility.common.conditional_echo_debug(
        opts,
        f"Decrypting file contents for file and saving to {str(enfile['localpath'])}",
    )
    with (
        enfile["localpath"]
        .with_name(enfile["localpath"].name + ".c4gh")
        .open(mode="rb") as f,
        enfile["localpath"].open(mode="wb") as out_f,
    ):
        while chunk := f.read(65564):
            nonce = chunk[:12]
            content = chunk[12:]

            try:
                out_f.write(
                    nacl.bindings.crypto_aead_chacha20poly1305_ietf_decrypt(
                        content,
                        None,
                        nonce,
                        enfile["session_key"],
                    )
                )
                if bar:
                    bar.update(len(chunk))
            except nacl.exceptions.CryptoError:
                click.echo(f"Could not decrypt {enfile['localpath']}.c4gh", err=True)
                break

    return 0


async def unlock(
    opts: sd_lock_utility.types.SDUnlockOptions,
    session: sd_lock_utility.types.SDAPISession,
):
    """Unlock an encrypted folder."""
    # Generate an ephemeral keypair
    privkey = nacl.public.PrivateKey.generate()
    sd_lock_utility.common.conditional_echo_verbose(
        opts, "Temporarily whitelisting a public key for decryption..."
    )
    await sd_lock_utility.client.whitelist_key(session, privkey.public_key.encode())  # type: ignore

    # Pre-fetch the token to make the object storage API endpoint defined
    if not opts["no_content_download"] and not opts["use_s3"]:
        sd_lock_utility.common.conditional_echo_debug(
            opts, "Authenticating with Openstack."
        )
        await sd_lock_utility.os_client.openstack_get_token(session)
    sd_lock_utility.common.conditional_echo_verbose(
        opts, "Checking container share status."
    )
    await sd_lock_utility.client.check_shared_status(session)
    if session["owner"]:
        sd_lock_utility.common.conditional_echo_debug(
            opts, "The files are in a shared container, accessing shared headers."
        )

    # Get all files in the path
    sd_lock_utility.common.conditional_echo_verbose(opts, "Gathering a list of files...")
    enfiles: list[sd_lock_utility.types.SDUtilFile] = []

    files_to_decrypt: list[tuple[pathlib.Path, list[str], list[str]]] = []
    if not opts["no_content_download"] and opts["no_path"]:
        sd_lock_utility.common.conditional_echo_verbose(
            opts, "Fetching a file listing from object storage..."
        )

        if opts["use_s3"]:
            try:
                files_to_decrypt = (
                    await sd_lock_utility.s3_client.s3_get_container_objects(
                        session,
                        opts["prefix"],
                    )
                )
            except ClientError as e:
                if e.response["ResponseMetadata"]["HTTPStatusCode"] in [403, 404]:
                    raise sd_lock_utility.exceptions.NoContainerAccess
                raise e
        else:
            try:
                files_to_decrypt = await sd_lock_utility.os_client.get_container_objects(  # type: ignore
                    session,
                    opts["prefix"],
                )
            except aiohttp.ClientResponseError as e:
                if e.status in [403, 404]:
                    raise sd_lock_utility.exceptions.NoContainerAccess
                raise e
    elif (opts["path"].is_file()) or (
        not opts["no_content_download"] and not opts["path"].exists()
    ):
        sd_lock_utility.common.conditional_echo_debug(
            opts, "Creating a dummy list for single file download..."
        )
        files_to_decrypt = [(pathlib.Path("."), [], [str(opts["path"])])]
    else:
        sd_lock_utility.common.conditional_echo_debug(
            opts, "Walking through the path to get a list of files..."
        )
        files_to_decrypt = list(opts["path"].walk())

    sd_lock_utility.common.conditional_echo_debug(
        opts, "Fetching encapsulated decryption keys for file listing."
    )

    # Display header fetch progress
    if opts["progress"]:
        click.echo("\nFiles prepared for download: 0", nl=False)

    try:
        for root, _, files in files_to_decrypt:
            for file in files:
                # Fetch and parse the file header
                path: pathlib.Path = root / file
                if not path.match("*.c4gh"):
                    sd_lock_utility.common.conditional_echo_verbose(
                        opts,
                        f"Skipping file {path} due to it not being an encrypted file.",
                    )
                    continue
                # If not downloading content, and got a prefix, use prefix when
                # fetching the header
                if opts["prefix"] and opts["no_content_download"]:
                    path = pathlib.Path(opts["prefix"]) / path

                sd_lock_utility.common.conditional_echo_debug(
                    opts, f"Fetching a re-encrypted header for {path}."
                )
                header = await sd_lock_utility.client.get_header(session, path)

                if not header:
                    click.echo(f"Found no header for {path}.", err=True)
                    continue

                header_file = io.BytesIO(header)
                session_keys, _ = crypt4gh.header.deconstruct(
                    header_file, [(0, privkey.encode(), None)]
                )

                sd_lock_utility.common.conditional_echo_debug(
                    opts, f"Available session keys for {path}: {len(session_keys)}"
                )

                # We'll have to create the prefix separately even though os.walkdir
                # gives it for us, due to openstack return missing precalculated
                # prefixes
                # Ensure necessary directories exist, don't create subfolder download prefix
                sd_lock_utility.common.conditional_echo_debug(
                    opts,
                    f"Ensuring parent folders exist, parents: {path.parent.relative_to(opts['prefix'])}",
                )
                path.parent.relative_to(opts["prefix"]).mkdir(parents=True, exist_ok=True)

                to_add: sd_lock_utility.types.SDUtilFile = {
                    "path": path.with_name(path.stem),
                    "localpath": path.with_name(path.stem).relative_to(opts["prefix"]),
                    "session_key": bytes(session_keys[0]),
                }

                sd_lock_utility.common.conditional_echo_debug(
                    opts, f"Adding file {to_add} for decryption."
                )

                enfiles.append(to_add)

                if opts["progress"]:
                    click.echo(f"\rFiles prepared for download: {len(enfiles)}", nl=False)
    finally:
        # Pop the temporary key from whitelist
        sd_lock_utility.common.conditional_echo_verbose(
            opts, "Removing temporary download key from whitelist."
        )
        await sd_lock_utility.client.unlist_key(session)

    for enfile in enfiles:
        if opts["no_content_download"]:
            size: int = (
                enfile["localpath"]
                .with_name(enfile["localpath"].name + ".c4gh")
                .stat()
                .st_size
            )
            if opts["progress"]:
                # Can't annotate progress bar without using click internal vars
                with click.progressbar(  # type: ignore
                    length=size, label=f"Decrypting {enfile['localpath']}.c4gh"
                ) as bar:
                    await process_file_unlock(session, opts, enfile, bar)
            else:
                await process_file_unlock(session, opts, enfile, None)
        else:
            try:
                if opts["use_s3"]:
                    await sd_lock_utility.s3_client.s3_download_decrypted_object_wrap_progress(
                        opts, session, enfile
                    )
                else:
                    await sd_lock_utility.os_client.openstack_download_decrypted_object_wrap_progress(
                        opts, session, enfile
                    )
            except nacl.exceptions.CryptoError:
                click.echo(f"Could not decrypt {enfile['localpath']}.c4gh", err=True)
        sd_lock_utility.common.conditional_echo_verbose(
            opts, f"Decrypted {enfile['localpath']}"
        )

    # Remove originals if required
    if opts["no_preserve_original"] and not opts["no_content_download"]:
        confirm = click.prompt(
            "Original file removal was scheduled after decryption. Do you want to continue with the removal?",
            default="n",
            type=click.Choice(choices=["y", "n"], case_sensitive=False),
            show_default=True,
            show_choices=True,
        )
        if confirm == "y":
            for enfile in enfiles:
                sd_lock_utility.common.conditional_echo_verbose(
                    opts, f"Deleting original file {enfile['localpath']}.c4gh"
                )
                enfile["localpath"].with_name(enfile["localpath"].name + ".c4gh").unlink()

    return 0


async def wrap_unlock_exceptions(opts: sd_lock_utility.types.SDUnlockOptions) -> int:
    """Wrap the unlock operation with required exception handling."""
    try:
        session = await sd_lock_utility.client.open_session(
            container=opts["container"],
            address=opts["sd_connect_address"],
            project_id=opts["project_id"],
            project_name=opts["project_name"],
            owner=opts["owner"],
            token=opts["sd_api_token"],
            os_auth_url=opts["openstack_auth_url"],
            no_check_certificate=opts["no_check_certificate"],
            use_s3=opts["use_s3"],
            ec2_access_key=opts["ec2_access_key"],
            ec2_secret_key=opts["ec2_secret_key"],
            s3_endpoint_url=opts["s3_endpoint_url"],
        )
    except sd_lock_utility.exceptions.NoToken:
        click.echo("No API access token was provided.", err=True)
        return 3
    except sd_lock_utility.exceptions.NoAddress:
        click.echo("No API address was provided.", err=True)
        return 3
    except sd_lock_utility.exceptions.NoProjectName:
        click.echo("Openstack project name was not provided.", err=True)
        return 3
    except sd_lock_utility.exceptions.NoContainer:
        click.echo("No container was provided for uploads.", err=True)
        return 3

    exc: typing.Any = None
    ret = 0
    try:
        async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(
                ssl=sd_lock_utility.common.get_ssl_context(session),
            ),
            raise_for_status=True,
            timeout=aiohttp.ClientTimeout(
                total=(3600 * 8),  # Allow request to run for 8 hours
                connect=240,
                sock_connect=60,
                sock_read=600,
            ),
        ) as cs:
            session["client"] = cs
            if session["use_s3"]:
                # If no s3 parameters are configured, try autoconfiguration
                if not sd_lock_utility.client.check_session_s3_params(session):
                    try:
                        # If we're using token auth, retrieving s3 creds requires uid to be present
                        if (
                            session["openstack_token"]
                            and not session["openstack_user_id"]
                        ):
                            click.echo(
                                "Openstack user id is required if token auth is used."
                            )
                            return 3
                        if (
                            not session["openstack_token"]
                            or not session["openstack_user_id"]
                        ):
                            # Init openstack token for retrieval if necessary
                            await sd_lock_utility.os_client.openstack_get_token(session)
                        await sd_lock_utility.os_client.init_s3_credentials(session)
                    except sd_lock_utility.exceptions.NoS3Access:
                        click.echo("Using S3, but could not initialize credentials.")
                        click.echo(
                            "Provide S3 credentials using the command line or environment."
                        )
                        click.echo(
                            "Alternatively provide Openstack auth information for automatic S3 configuration."
                        )
                        return 3

                async with aioboto3.Session().client(
                    service_name="s3",
                    endpoint_url=session["s3_endpoint_url"],
                    aws_access_key_id=session["ec2_access_key"],
                    aws_secret_access_key=session["ec2_secret_key"],
                    config=botocore.config.Config(
                        request_checksum_calculation="when_required",
                        response_checksum_validation="when_required",
                    ),
                ) as s3:
                    session["s3_client"] = s3
                    ret = await unlock(opts, session)
            else:
                ret = await unlock(opts, session)
        await asyncio.sleep(0.250)
    except asyncio.CancelledError:
        click.echo("Received a keyboard interrupt, aborting...", err=True)
        click.echo("Files that were already downloaded will not be removed.", err=True)
        return 0
    except sd_lock_utility.exceptions.NoOpenstackCredentials:
        click.echo("No Openstack username and/or password provided.")
        return 3
    except sd_lock_utility.exceptions.NoAuthenticationURL:
        click.echo("No Openstack authentication URL provided.")
        return 3
    except sd_lock_utility.exceptions.NoProjectId:
        click.echo("Openstack project id was not provided.", err=True)
        return 3
    except sd_lock_utility.exceptions.NoContainerAccess:
        click.echo("Container cannot be accessed.", err=True)
        click.echo("Check that provided container name is correct.", err=True)
        return 3
    except aiohttp.ClientResponseError as cex:
        if cex.status == 401 and not opts["debug"]:
            click.echo("Authentication was not successful.", err=True)
            click.echo(
                "Check that your SD Connect token is still valid and Openstack credentials are correct.",
                err=True,
            )
        else:
            exc = cex
    except Exception as e:
        exc = e
    finally:
        # Log unhandled exceptions but don't let them bubble
        if exc is not None:
            sd_lock_utility.common.print_traceback()
            raise exc

    return ret
