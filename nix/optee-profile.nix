# The OP-TEE PKCS#11 TA's module profile (docs/PLAN.md B3), probed in QEMU: TF-A, OP-TEE and
# Linux on an emulated ARMv8 `virt` machine with the secure world on, as nixpkgs'
# nixos/tests/optee.nix boots them, and `caprobe regenerate` on the TA's first token through
# libckteec.so. An aarch64-linux build: the guest needs `secure=on`, which KVM cannot give, so it
# is TCG on every host. The output holds the regenerated file and caprobe's exit code;
# scripts/regen-optee-profile.sh copies it into profiles/modules.
{
  pkgs,
  # The Nix-built tools (packages.cakeys): their caprobe carries the patched cryptoki that the
  # write probes need.
  cakeys,
  # The committed module profiles, for the diff and for the [migration] and [manual] sections.
  profiles,
  # The profile's name, which is also its file's.
  name,
}:
let
  inherit (pkgs) lib;
  libckteec = "${lib.getLib pkgs.optee-client}/lib/libckteec.so";
  file = "${lib.last (lib.splitString "/" name)}.toml";
  committed = "${profiles}/${name}.toml";
  # The PKCS#11 TA's heap, in bytes (below).
  heapSize = 1024 * 1024;
in
pkgs.testers.runNixOSTest {
  name = "cakeys-optee-profile";
  # RSA up to 4096 bits (caprobe's REGENERATE_RSA_MAX_BITS), generated in the emulated secure
  # world.
  globalTimeout = 6 * 3600;
  # TCG (secure=on): the guest needs no KVM, so any builder that runs NixOS tests can run it.
  requiredFeatures.kvm = lib.mkForce false;

  nodes.machine =
    { pkgs, ... }:
    let
      inherit (pkgs) armTrustedFirmwareQemu ubootQemuAarch64;
      # OP-TEE and its PKCS#11 TA with a 1 MiB TA heap. The default, 32 KiB
      # (CFG_PKCS11_TA_HEAP_SIZE), holds a few keys: past them every create, import and
      # generation is CKR_DEVICE_MEMORY, which the probe can only record as untested.
      opteeQemuAarch64 = pkgs.opteeQemuAarch64.override {
        extraMakeFlags = [
          "PLATFORM_FLAVOR=qemu_armv8a"
          "CFG_PKCS11_TA_HEAP_SIZE=${toString heapSize}"
        ];
      };
      # As nixos/tests/optee.nix: U-Boot's default load addresses are too low for a NixOS
      # kernel and initrd.
      uboot = ubootQemuAarch64.overrideAttrs (old: {
        postPatch = (old.postPatch or "") + ''
          substituteInPlace board/emulation/qemu-arm/qemu-arm.env \
            --replace-fail "kernel_addr_r=0x40400000" "kernel_addr_r=0x50000000" \
            --replace-fail "ramdisk_addr_r=0x44000000" "ramdisk_addr_r=0x58000000"
        '';
      });
      bios = armTrustedFirmwareQemu.override {
        extraMakeFlags = [
          "SPD=opteed"
          "BL32=${opteeQemuAarch64}/tee-header_v2.bin"
          "BL32_EXTRA1=${opteeQemuAarch64}/tee-pager_v2.bin"
          "BL32_EXTRA2=${opteeQemuAarch64}/tee-pageable_v2.bin"
          "BL33=${uboot}/u-boot.bin"
          "all"
          "fip"
        ];
        filesToInstall = [
          "build/qemu/release/bl1.bin"
          "build/qemu/release/fip.bin"
        ];
        postInstall = ''
          dd if=$out/bl1.bin of=$out/bios.bin bs=4096 conv=notrunc
          dd if=$out/fip.bin of=$out/bios.bin seek=64 bs=4096 conv=notrunc
        '';
      };
    in
    {
      virtualisation = {
        inherit bios;
        cores = 2;
        memorySize = 2048;
        qemu.options = [
          "-machine virt,secure=on,accel=tcg,gic-version=2"
          "-cpu cortex-a57"
        ];
      };
      boot.loader.grub.enable = false;
      boot.kernelModules = [ "optee" ];
      services.tee-supplicant = {
        enable = true;
        # The PKCS#11 TA.
        trustedApplications = [ "${opteeQemuAarch64.devkit}/ta/fd02c9da-306c-48c7-a49c-bbd827ae86ee.ta" ];
      };
      environment.systemPackages = [ pkgs.opensc ];
    };

  # Token kmtest, user PIN 1234, SO PIN 5678, as nix/token-env.sh sets up the software tokens.
  testScript = ''
    import time

    machine.wait_for_unit("tee-supplicant.service")
    for cmd in [
      "pkcs11-tool --module ${libckteec} --init-token --slot 0 --so-pin 5678 --label kmtest",
      "pkcs11-tool --module ${libckteec} --token-label kmtest --login --login-type so --so-pin 5678 --init-pin --pin 1234",
      "mkdir -p /tmp/probe/out && echo 1234 > /tmp/probe/pin",
      "test ! -e ${committed} || cp ${committed} /tmp/probe/out/${file}",
    ]:
      machine.succeed(cmd)
    machine.succeed("""cat > /tmp/probe/keys.toml <<EOF
    [tokens.optee]
    module = "${libckteec}"
    tokenLabel = "kmtest"
    pinFile = "/tmp/probe/pin"
    probe = { scratch = true }
    EOF""")

    start = time.monotonic()
    # 15 is drift, the rows named: the file is written anyway, and the diff is for review.
    rc, out = machine.execute(
      "${cakeys.caprobe}/bin/caprobe --config /tmp/probe/keys.toml regenerate ${name}"
      + " --profiles ${profiles} --token optee --out /tmp/probe/out/${file} --accept 2>&1",
      timeout=None,
    )
    print(out)
    print(f"caprobe regenerate: exit {rc} after {time.monotonic() - start:.0f} s")
    assert rc in (0, 15), f"caprobe regenerate failed: exit {rc}"
    machine.succeed(f"echo {rc} > /tmp/probe/out/rc")
    machine.succeed("pkcs11-tool --module ${libckteec} --show-info > /tmp/probe/out/info")
    machine.copy_from_machine("/tmp/probe/out/${file}")
    machine.copy_from_machine("/tmp/probe/out/rc")
    machine.copy_from_machine("/tmp/probe/out/info")
  '';
}
