# Knock Control 4.1.1

Server-side changes for OpenWrt APKs and Linux DEB/RPM packages.

- `apply` and `rule-set` keep profile revisions while applying the current rules and clearing temporary grants.
- `revoke` disables the profile and clears its grants while preserving its revision.
- `knock-control bump-revision PROFILE_ID` increments the selected profile and clears its grants. Export and reimport that profile before the next browser knock.

Existing profiles work with the 4.1.0 Firefox, Chromium and web clients after a server upgrade. The release includes the compatible browser downloads alongside the new server packages.
