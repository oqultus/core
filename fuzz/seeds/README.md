Seed inputs for the SecureCore MLS fuzz targets: real OpenMLS 0.9.2 messages on suite 0x004E
(a Welcome, a PrivateMessage, KeyPackages, and a classical-suite KeyPackage), generated from fixed
public test seeds by `crates/securecore-core/examples/ds_fixture.rs`. `scripts/fuzz-campaign.sh`
copies them into the (git-ignored) working corpus before each run.
