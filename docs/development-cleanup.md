# Upgrading existing development installations

Version 2 interface definitions use `addresses` lists for static IPv4 and
IPv6, including a single static address. For example, replace
`address: 192.0.2.1/24` with `addresses: [192.0.2.1/24]`. Keep the CIDR
prefix and repeat the edit for each static family. Gateway declarations in
`routing.yaml` still use `address`. Installations from before the device and
interface split also need to provision the current layout from one of the
[complete examples](../configs/examples).

An existing applied revision with scalar addresses cannot be read by the new
release: the baseline model is parsed from the applied revision's YAML, and a
change of the YAML schema is a deliberate break. A newer renderer alone is not:
the baseline holds the exact bytes recorded at apply time (state schema 3), so
different generated artifacts from the same YAML appear as an ordinary plan,
never as an unreadable baseline. State written before schema 3 holds hashes only
and is adopted from the host while every installed file still matches. A
development upgrade across a YAML schema change requires a fresh operational
baseline. Use a disposable installation or plan a controlled cutover on the
development appliance.

1. Arrange console or out-of-band access and a maintenance window. Stop
   automated Kavernis invocations and configuration-management writers.
2. Back up `/etc/kavernis`, the internal Git history, the SQLite database and
   any `-wal` or `-shm` sidecars, and the current networkd configuration offline.
   Keep the old binary and backups available for console recovery.
3. Edit the desired YAML for the new syntax. Archive the old internal history
   and state database with its sidecars outside the active state directory.
   Retain any user-managed Git repository under `/etc/kavernis`.
4. Inventory the previous managed networkd artifacts with this read-only command.

   ```bash
   sudo find /etc/systemd/network -maxdepth 1 -regextype posix-extended \
     -type f -regex '.*/10-kavernis-[a-z][a-z0-9-]*\.(network|netdev)' -print
   ```

   Review each entry against the previous installation's records. Archive only
   files whose ownership you can establish. Retire the previous Kavernis-owned
   virtual links from the console, or use a controlled reboot after archiving
   their definitions. Initial apply refuses managed artifacts without a
   baseline and existing virtual links it cannot prove it owns. Ensure the
   desired physical devices are present and that their bridge membership is
   compatible with initial adoption.
5. Review the candidate with `kavernis plan network`, then activate it from the
   console with `sudo kavernis apply network --confirm`. Verify
   `kavernis status network`, device topology, addresses and routes before
   resuming automation.

Normal activation creates a new history and operational database. Retain the
previous history with its old release and backups. Historical revisions using
scalar interface addresses cannot be used for rollback under the new release.
