# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Calendar Versioning](https://calver.org/).

## [Unreleased]

### Changed

- Configure Renovate to require dependency dashboard approval for all updates

### Added

- (users) reminder that github is not actively monitored

## [2026.12.0] - 2026-12-02

### Fixed

- (users) `sd-unlock` no longer checks for CSC username and password when it's not necessary
- `sd-unlock` no longer checks for CSC/Openstack username and password when it's not necessary

## [2026.11.0] - 2026-11-12

### Changed

- Configure updated version of botocore to calculate checksums only when required
- use new runners in CI pipelines (#32)

### Added

- (users) pipeline now builds additional ARM versions for linux and legacy-linux binaries
- legacy image builder as a test job in gitlab pipeline

### Fixed

- Fix unlock functionality by enforcing session key type
- cosmetic issues in build pipelines

## [2026.10.6] - 2026-10-20

### Changed

- (users) swift mode is now considered deprecated and the tool will alert the user when it's used.

### Fixed

- (users) SD Lock Util should now be more performant when uploading in SD Connect v3 mode (current default)

### Added

- (users) SD Lock Util now supports `--force-shared-upload` flag to only allow uploading to a shared bucked.

## [2026.10.5] - 2026-10-13

### Added

- (users) version information is now printed automatically when invoking any sd-lock-util command

### Fixed

- (users) --version flag now works

## [2026.10.4] - 2026-10-12

### Fixed

- (users) large object downloads should no longer time out

## [2026.10.3] - 2026-10-07

### Fixed

- missing pubkey

## [2026.10.2] - 2026-10-05

### Fixed

- (users) bucket acl conversion is overwriting CLI owner access preservation in bucket policies
- bucket acl conversion is overwriting CLI owner access preservation in bucket policies

## [2026.10.1] - 2026-10-05

### Fixed

- (users) `sd-lock-util fix-shared-bucket-segment-access` no longer fails if `SD_CONNECT_API_TOKEN` and `SD_CONNECT_API_ADDRESS` are undefined.

## [2026.10.0] - 2026-10-05

### Added

- (users) `sd-lock-util` can now be used to fix segment access in shared buckets for s3

## [2026.9.4] - 2026-09-25

### Fixed

- Absolute paths in lock command no longer return authentication errors (#38)

### Changed

- Enforce relative paths within current working directory in lock command (#38)

## [2026.9.3] - 2026-09-24

### Fixed

- (users) uploads to shared buckets should work again in SD Connect v3
- flip the meaning of active project and for parameter in query string

## [2026.9.2] - 2026-09-23

### Fixed

- Fixed fetching empty bucket share whitelist error

### Changed

- Make s3 mode the default
- Changed function name

## [2026.9.1] - 2026-09-17

### Fixed

- Fixed attempt to create a bucket after head bucket request error 403 (#34)

### Added

- Added function for syncing shares to SD Connect sharing API

## [2026.9.0] - 2026-09-02

### Added

- Improve error messages (#21)

## [2026.8.2] - 2026-08-21

### Added

- (users) new command "sd-push-headers" for pushing a header manifest file to vault
- (users) isolated mode for sd-lock for encrypting files without SD API connection, which creates an header manifest file

## [2026.8.1] - 2026-08-18

### Fixed

- import boto requirements as a hidden import when building binaries

## [2026.8.0] - 2026-08-14

### Added

- Added Unauthorized exception

### Fixed

- tox test runner should no longer run into issues when running the black step

### Changed

- (users) release build should now update version automatically
- release build should now update version automatically

## [2026.7.0] - 2026-07-28

### Added

- allow incompatible bucket name exceptions to bubble through correctly in s3 checks
- support listing projects for selection from the keystone API in the client
- support listing objects from the swift API in the client

### Changed

- (users) flag nonexistent headers in header migration command
- flag nonexistent headers in header migration command

## [2026.6.0] - 2026-06-11

### Fixed

- env ASSET_NAME properly defined as job wide env

## [2026.5.1] - 2026-05-27

## [2026.5.0] - 2026-05-11

### Added

- (users) legacy binary - python 3.12 - glibc 2.28
- legacy binary build pipeline

### Removed

- old unused windows signing pipeline

## [2026.3.4] - 2026-03-31

### Fixed

- (users) sharing migration can now correctly migrate vault sharing in cases where the bucket name changes in migration

## [2026.3.3] - 2026-03-31

### Added

- (users) `sd-lock-util` can now be used to migrate sharing from Swift to S3, either within the same bucket, or between converted bucket names.
- `sd-lock-util` can now be used to migrate sharing from Swift to S3, either within the same bucket, or between converted bucket names.

## [2026.3.2] - 2026-03-18

### Fixed

- (users) Certificate loading fails in contexts where organization CAs are required to access internet (e.g. when using a proxy)
- Correctly load system CAs upon ClientSession initialization
- (users) git clone instructions in README.md now work as expected

## [2026.3.1] - 2026-03-12

### Fixed

- (users) sd-lock-util header migration no longer breaking when some headers are missing

## [2026.3.0] - 2026-03-10

### Changed

- (users) configure s3 automatically if username and password are provided
- add automatic configuration of s3 variables if possible

## [2026.1.0] - 2026-01-20

### Added

- (users) file header retrieval progress is now displayed by default
- (users) file header addition progress is now displayed by default
- file header retrieval progress is now displayed by default (i.e. when `--progress` is toggled on)
- file header addition progress is now displayed by default (i.e. when `--progress` is toggled on)

### Removed

- omitted separate tests for download body slicer, now tested in new `test_common.py`

### Changed

- (users) download performance for s3 downloads is now improved after moving to use s3 presigned URLs
- download body slicer refactored to `sd_lock_util.common` as the same function can now be used by both `swift` and `s3` implementations
- s3 downloads now use presigned URLs and normal `aiohttp` get requests, should improve download performance

## [2025.12.1] - 2025-12-18

### Fixed

- (users) self-shared buckets no longer fail due to missing whitelist entry
- self-shared buckets no longer try to use the owner parameter with own project

## [2025.12.0] - 2025-12-05

### Added

- (users) sd-migrate-headers command can be used to migrate headers between bucket copies
- sd-migrate-headers command can be used to migrate headers between bucket copies


[Unreleased]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.12.0...HEAD
[2026.12.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.11.0...2026.12.0
[2026.11.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.10.6...2026.11.0
[2026.10.6]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.10.5...2026.10.6
[2026.10.5]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.10.4...2026.10.5
[2026.10.4]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.10.3...2026.10.4
[2026.10.3]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.10.2...2026.10.3
[2026.10.2]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.10.1...2026.10.2
[2026.10.1]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.10.0...2026.10.1
[2026.10.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.9.4...2026.10.0
[2026.9.4]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.9.3...2026.9.4
[2026.9.3]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.9.2...2026.9.3
[2026.9.2]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.9.1...2026.9.2
[2026.9.1]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.9.0...2026.9.1
[2026.9.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.8.2...2026.9.0
[2026.8.2]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.8.1...2026.8.2
[2026.8.1]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.8.0...2026.8.1
[2026.8.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.7.0...2026.8.0
[2026.7.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.6.0...2026.7.0
[2026.6.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.5.1...2026.6.0
[2026.5.1]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.5.0...2026.5.1
[2026.5.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.3.4...2026.5.0
[2026.3.4]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.3.3...2026.3.4
[2026.3.3]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.3.2...2026.3.3
[2026.3.2]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.3.1...2026.3.2
[2026.3.1]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.3.0...2026.3.1
[2026.3.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2026.1.0...2026.3.0
[2026.1.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2025.12.1...2026.1.0
[2025.12.1]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/compare/2025.12.0...2025.12.1
[2025.12.0]: https://gitlab.ci.csc.fi/sds-dev/sd-connect/sd-lock-util/-/releases/2025.12.0
