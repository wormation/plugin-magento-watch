# Changelog

## [Unreleased](https://github.com/wormation/plugin-magento-watch/compare/v0.3.0...HEAD)

## [0.3.0](https://github.com/wormation/plugin-magento-watch/releases/tag/v0.3.0) - 2026-12-27

### Added

- Choose versions, bulletins, quality patches, upstream fixes and Composer
  packages from the public API without a connection. Upgrade the server,
  workers and Admin UI to Wormation 0.71.0+ before installing 0.3.0.
  Leave individual lookup grants off to use direct input or expressions.
  Keep 0.2.0 enabled for existing pins. Review the new grants, upgrade
  drafts and run them before publishing. Saved IDs and mappings still work.

### Fixed

- Stop a stalled request after 25 seconds so the node can explain how to
  recover before the worker's 30-second execution deadline.

## [0.2.0](https://github.com/wormation/plugin-magento-watch/releases/tag/v0.2.0) - 2026-12-25

### Added

- Check releases, system requirements, security bulletins and service health in Magento Watch.
- Find quality patches and upstream fixes by version, search or ID. Download Composer ZIPs and package diffs as Wormation binary references.
- Run both nodes against the public Magento Watch API without a credential. Use searchable resource and operation menus, direct input or expressions, and three importable example flows.
