{
  pkgs,
  oxssh,
  oxsshNixCopyPluginModule ? ./nixos-module.nix,
}:
let
  inherit (pkgs) lib;
  oxsshPkg = oxssh.packages.${pkgs.stdenv.hostPlatform.system}.oxssh;
  opensshBin = "${pkgs.openssh}/bin/ssh";
  sharedExt = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
in
pkgs.testers.runNixOSTest {
  name = "oxssh-nix-copy-plugin-vm";

  nodes = {
    client =
      { pkgs, ... }:
      {
        imports = [
          oxssh.nixosModules.default
          oxsshNixCopyPluginModule
        ];

        virtualisation = {
          memorySize = 1536;
          diskSize = 4096;
        };

        users.users.alice = {
          isNormalUser = true;
          home = "/home/alice";
          createHome = true;
        };

        users.users.bob = {
          isNormalUser = true;
          home = "/home/bob";
          createHome = true;
        };

        programs.oxssh = {
          enable = true;
          package = oxsshPkg;
          replaceOpenSsh = true;
        };

        programs.oxssh-nix-copy-plugin.enable = true;

        nix.settings = {
          experimental-features = [
            "nix-command"
            "flakes"
          ];
          substituters = lib.mkForce [ ];
          sandbox = false;
          trusted-users = [
            "root"
            "alice"
          ];
        };

        environment.systemPackages = [
          pkgs.coreutils
          pkgs.openssh
        ];
      };

    oxserver =
      { pkgs, ... }:
      {
        imports = [
          oxssh.nixosModules.default
          oxsshNixCopyPluginModule
        ];

        virtualisation = {
          memorySize = 1536;
          diskSize = 4096;
        };

        users.users.alice = {
          isNormalUser = true;
          home = "/home/alice";
          createHome = true;
        };

        users.users.bob = {
          isNormalUser = true;
          home = "/home/bob";
          createHome = true;
        };

        services.oxsshd = {
          enable = true;
          package = oxsshPkg;
          ports = [ 22 ];
          udpEnabled = true;
          tcpEnabled = true;
          ssh3Enabled = false;
          requirePostQuantum = true;
          permitRootLogin = "no";
          passwordAuthentication = false;
          kbdInteractiveAuthentication = false;
          pubkeyAuthentication = true;
          openFirewall = true;
        };

        programs.oxssh-nix-copy-plugin.enable = true;

        nix.settings = {
          experimental-features = [
            "nix-command"
            "flakes"
          ];
          substituters = lib.mkForce [ ];
          sandbox = false;
          trusted-users = [
            "root"
            "alice"
          ];
        };

        environment.systemPackages = [ pkgs.coreutils ];

        # Specialisation used to test PermitRichTransport=no decline fallback
        # and rich-transport=true strict failure via a real NixOS switch.
        specialisation.noRich.configuration = {
          services.oxsshd.permitRichTransport = lib.mkForce false;
        };
      };

    sshserver =
      { pkgs, ... }:
      {
        virtualisation = {
          memorySize = 1024;
          diskSize = 4096;
        };

        users.users.alice = {
          isNormalUser = true;
          home = "/home/alice";
          createHome = true;
        };

        services.openssh = {
          enable = true;
          openFirewall = true;
          settings = {
            PasswordAuthentication = false;
            KbdInteractiveAuthentication = false;
            PermitRootLogin = "no";
          };
        };

        nix.settings = {
          experimental-features = [
            "nix-command"
            "flakes"
          ];
          substituters = lib.mkForce [ ];
          sandbox = false;
          trusted-users = [
            "root"
            "alice"
          ];
        };

        environment.systemPackages = [ pkgs.coreutils ];
      };
  };

  testScript = ''
    start_all()

    for m in (client, oxserver, sshserver):
        m.wait_for_unit("multi-user.target")
        m.wait_for_unit("nix-daemon.socket")

    oxserver.wait_for_unit("oxsshd.service")
    oxserver.wait_for_open_port(22)
    sshserver.wait_for_unit("sshd.service")
    sshserver.wait_for_open_port(22)

    # 1. Verify /etc/nix/nix.conf plugin-files & helper installation without Nix fork
    nix_conf = client.succeed("cat /etc/nix/nix.conf")
    assert "plugin-files" in nix_conf and "liboxssh-nix-store${sharedExt}" in nix_conf, (
        f"plugin-files missing from /etc/nix/nix.conf:\n{nix_conf}"
    )
    oxserver.succeed("command -v oxssh-nix-helper")
    oxserver.succeed("oxssh-nix-helper --help | grep -q -- '--stdio'")
    client.succeed("ssh -Q oxssh-rich | grep -q '^oxssh-rich 1 '")

    # 2. Provision ephemeral ed25519 keys for alice (trusted) and bob (untrusted)
    for user, servers in (("alice", (oxserver, sshserver)), ("bob", (oxserver,))):
        client.succeed(
            f"su - {user} -c 'mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            "ssh-keygen -q -t ed25519 -N \"\" -f ~/.ssh/id_ed25519'"
        )
        pub_key = client.succeed(f"cat /home/{user}/.ssh/id_ed25519.pub").strip()
        for srv in servers:
            srv.succeed(
                f"install -d -m 700 -o {user} -g users /home/{user}/.ssh && "
                f"printf '%s\\n' {pub_key!r} > /home/{user}/.ssh/authorized_keys && "
                f"chown {user}:users /home/{user}/.ssh/authorized_keys && "
                f"chmod 600 /home/{user}/.ssh/authorized_keys"
            )
        client.succeed(
            f"su - {user} -c 'cat > ~/.ssh/config <<EOF\n"
            "Host oxserver sshserver\n"
            f"  User {user}\n"
            "  IdentityFile ~/.ssh/id_ed25519\n"
            "  IdentitiesOnly yes\n"
            "  BatchMode yes\n"
            "  StrictHostKeyChecking accept-new\n"
            "EOF\n"
            "chmod 600 ~/.ssh/config'"
        )

    # Sanity-check SSH connectivity over both oxsshd and stock sshd
    client.succeed("su - alice -c 'ssh oxserver true'")
    client.succeed("su - alice -c 'ssh sshserver true'")
    client.succeed("su - bob -c 'ssh oxserver true'")

    # 3. Verify oxssh:// works natively via /etc/nix/nix.conf (no --option plugin-files)
    # and respects trusted-users vs untrusted users through oxssh-nix-helper.
    info = client.succeed("su - alice -c 'nix store info --store oxssh://oxserver 2>&1'")
    assert "Store URL: oxssh://oxserver" in info, f"unexpected store info:\n{info}"
    assert "Trusted: 1" in info, f"alice should be trusted on oxserver:\n{info}"

    bob_info = client.succeed("su - bob -c 'nix store info --store oxssh://oxserver 2>&1'")
    assert "Trusted: 0" in bob_info, f"bob should be untrusted on oxserver:\n{bob_info}"

    # 4. Create >10 MiB random payload + 3-node reference DAG closure on client
    client.succeed("dd if=/dev/urandom of=/tmp/rand.bin bs=1M count=10 status=none")
    p_rand = client.succeed("su - alice -c 'nix store add /tmp/rand.bin'").strip()
    sys_name = client.succeed("nix eval --raw --impure --expr builtins.currentSystem").strip()
    client.succeed(
        f"cat > /tmp/dag.nix <<'EOF'\n"
        f"let\n"
        f"  leaf = derivation {{\n"
        f"    name = \"vm-dag-leaf\";\n"
        f"    system = \"{sys_name}\";\n"
        f"    builder = \"/bin/sh\";\n"
        f"    args = [ \"-c\" \"echo vm-leaf-data > $out\" ];\n"
        f"  }};\n"
        f"  mid = derivation {{\n"
        f"    name = \"vm-dag-mid\";\n"
        f"    system = \"{sys_name}\";\n"
        f"    builder = \"/bin/sh\";\n"
        f"    args = [ \"-c\" \"echo ''${{leaf}} > $out\" ];\n"
        f"  }};\n"
        f"in derivation {{\n"
        f"  name = \"vm-dag-top\";\n"
        f"  system = \"{sys_name}\";\n"
        f"  builder = \"/bin/sh\";\n"
        f"  args = [ \"-c\" \"echo ''${{mid}} > $out\" ];\n"
        f"}}\n"
        f"EOF"
    )
    p_top = client.succeed("su - alice -c 'nix build --no-link --print-out-paths --impure -f /tmp/dag.nix'").strip()

    rand_sha = client.succeed(f"sha256sum {p_rand} | awk '{{print $1}}'").strip()
    closure = client.succeed(f"nix path-info -r {p_top}").strip().splitlines()
    assert len(closure) == 3, f"expected 3-node DAG closure, got {closure}"

    # Verify untrusted user bob cannot push unsigned input-addressed derivation outputs to oxserver
    client.fail(f"su - bob -c \"nix copy --no-check-sigs --to oxssh://oxserver {p_top}\"")

    # 5. Mode 2 auto-dispatch push over QUIC oxssh/1 -> oxsshd -> oxssh-nix-helper -> nix-daemon
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --to 'oxssh://oxserver?rich-transport=true' {p_rand} {p_top} 2>/tmp/m2_push.log\""
    )
    m2_push_log = client.succeed("cat /tmp/m2_push.log")
    assert "OxSSH rich transport accepted" in m2_push_log, m2_push_log
    assert "negotiated feature 'bulk-sideband-v1'" in m2_push_log, m2_push_log
    assert oxserver.succeed(f"sha256sum {p_rand} | awk '{{print $1}}'").strip() == rand_sha
    for cp in closure:
        assert (
            oxserver.succeed(f"sha256sum {cp} | awk '{{print $1}}'").strip()
            == client.succeed(f"sha256sum {cp} | awk '{{print $1}}'").strip()
        )

    # 5b. Mode 2 single-path addToStore
    client.succeed("dd if=/dev/urandom of=/tmp/single.bin bs=1M count=2 status=none")
    single_sha = client.succeed("sha256sum /tmp/single.bin | awk '{print $1}'").strip()
    p_single = client.succeed(
        "su - alice -c \"nix --debug store add --store 'oxssh://oxserver?rich-transport=true' /tmp/single.bin 2>/tmp/m2_single.log\""
    ).strip()
    assert oxserver.succeed(f"sha256sum {p_single} | awk '{{print $1}}'").strip() == single_sha

    # 5c. Mode 2 ControlMaster (max-connections=2) push
    client.succeed("dd if=/dev/urandom of=/tmp/mux.bin bs=1M count=4 status=none")
    p_mux = client.succeed("su - alice -c 'nix store add /tmp/mux.bin'").strip()
    mux_sha = client.succeed(f"sha256sum {p_mux} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --to 'oxssh://oxserver?rich-transport=true&max-connections=2' {p_mux} 2>/tmp/m2_mux.log\""
    )
    m2_mux_log = client.succeed("cat /tmp/m2_mux.log")
    assert "OxSSH rich transport accepted" in m2_mux_log, m2_mux_log
    assert "negotiated feature 'bulk-sideband-v1'" in m2_mux_log, m2_mux_log
    assert oxserver.succeed(f"sha256sum {p_mux} | awk '{{print $1}}'").strip() == mux_sha

    # 6. Mode 2 pull from oxserver to client (>10 MiB payload)
    oxserver.succeed("dd if=/dev/urandom of=/tmp/remote.bin bs=1M count=10 status=none")
    p_remote = oxserver.succeed("su - alice -c 'nix store add /tmp/remote.bin'").strip()
    remote_sha = oxserver.succeed(f"sha256sum {p_remote} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --from 'oxssh://oxserver?rich-transport=true' {p_remote} 2>/tmp/m2_pull.log\""
    )
    m2_pull_log = client.succeed("cat /tmp/m2_pull.log")
    assert "OxSSH rich transport accepted" in m2_pull_log, m2_pull_log
    assert "negotiated feature 'bulk-sideband-v1'" in m2_pull_log, m2_pull_log
    assert client.succeed(f"sha256sum {p_remote} | awk '{{print $1}}'").strip() == remote_sha

    # 7. Mode 1 SPLICE push + plain pull against stock nix-daemon behind oxsshd
    client.succeed("dd if=/dev/urandom of=/tmp/m1.bin bs=1M count=10 status=none")
    p_m1 = client.succeed("su - alice -c 'nix store add /tmp/m1.bin'").strip()
    m1_sha = client.succeed(f"sha256sum {p_m1} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --to 'oxssh://oxserver?rich-transport=true&remote-program=nix-daemon' {p_m1} 2>/tmp/m1_push.log\""
    )
    m1_push_log = client.succeed("cat /tmp/m1_push.log")
    assert "OxSSH rich transport accepted" in m1_push_log, m1_push_log
    assert "negotiated feature 'bulk-sideband-v1'" not in m1_push_log, m1_push_log
    assert oxserver.succeed(f"sha256sum {p_m1} | awk '{{print $1}}'").strip() == m1_sha

    oxserver.succeed("dd if=/dev/urandom of=/tmp/m1_remote.bin bs=1M count=2 status=none")
    p_m1_remote = oxserver.succeed("su - alice -c 'nix store add /tmp/m1_remote.bin'").strip()
    m1_remote_sha = oxserver.succeed(f"sha256sum {p_m1_remote} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --from 'oxssh://oxserver?rich-transport=true&remote-program=nix-daemon' {p_m1_remote} 2>/tmp/m1_pull.log\""
    )
    assert client.succeed(f"sha256sum {p_m1_remote} | awk '{{print $1}}'").strip() == m1_remote_sha

    # 8. Remote `nix build --store oxssh://oxserver`
    client.succeed(
        f"cat > /tmp/remote_build.nix <<'EOF'\n"
        f"derivation {{\n"
        f"  name = \"vm-remote-build\";\n"
        f"  system = \"{sys_name}\";\n"
        f"  builder = \"/bin/sh\";\n"
        f"  args = [ \"-c\" \"echo built-in-vm > $out\" ];\n"
        f"}}\n"
        f"EOF"
    )
    built = client.succeed(
        "su - alice -c \"nix build --no-link --print-out-paths --store 'oxssh://oxserver?rich-transport=true' --impure -f /tmp/remote_build.nix\""
    ).strip()
    assert oxserver.succeed(f"cat {built}").strip() == "built-in-vm"

    # 9. Side-by-side oxssh auto-discovery + explicit OpenSSH client fallback + OXSSH_RICH=0
    client.succeed(
        "mkdir -p /tmp/sidebyside && "
        "ln -sf ${opensshBin} /tmp/sidebyside/ssh && "
        "ln -sf $(command -v oxssh) /tmp/sidebyside/oxssh"
    )
    client.succeed("dd if=/dev/urandom of=/tmp/sbs.bin bs=1M count=1 status=none")
    p_sbs = client.succeed("su - alice -c 'nix store add /tmp/sbs.bin'").strip()
    sbs_sha = client.succeed(f"sha256sum {p_sbs} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"PATH=/tmp/sidebyside:$PATH nix --debug copy --no-check-sigs --to 'oxssh://oxserver?rich-transport=true' {p_sbs} 2>/tmp/sbs.log\""
    )
    sbs_log = client.succeed("cat /tmp/sbs.log")
    assert "OxSSH rich transport accepted" in sbs_log, sbs_log
    assert "negotiated feature 'bulk-sideband-v1'" in sbs_log, sbs_log
    assert oxserver.succeed(f"sha256sum {p_sbs} | awk '{{print $1}}'").strip() == sbs_sha

    client.succeed("dd if=/dev/urandom of=/tmp/optout.bin bs=1M count=1 status=none")
    p_optout = client.succeed("su - alice -c 'nix store add /tmp/optout.bin'").strip()
    optout_sha = client.succeed(f"sha256sum {p_optout} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"OXSSH_RICH=0 nix --debug copy --no-check-sigs --to oxssh://oxserver {p_optout} 2>/tmp/optout.log\""
    )
    assert "OxSSH rich transport accepted" not in client.succeed("cat /tmp/optout.log")
    assert oxserver.succeed(f"sha256sum {p_optout} | awk '{{print $1}}'").strip() == optout_sha

    client.fail(
        f"su - alice -c \"OXSSH_RICH=0 nix --debug copy --no-check-sigs --to 'oxssh://oxserver?rich-transport=true' {p_optout}\""
    )

    client.succeed("dd if=/dev/urandom of=/tmp/openssh_cli.bin bs=1M count=1 status=none")
    p_oc = client.succeed("su - alice -c 'nix store add /tmp/openssh_cli.bin'").strip()
    oc_sha = client.succeed(f"sha256sum {p_oc} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --to 'oxssh://oxserver?ssh-program=${opensshBin}' {p_oc} 2>/tmp/openssh_cli.log\""
    )
    assert "OxSSH rich transport accepted" not in client.succeed("cat /tmp/openssh_cli.log")
    assert oxserver.succeed(f"sha256sum {p_oc} | awk '{{print $1}}'").strip() == oc_sha

    # 10. Stock OpenSSH target fallback (push + pull)
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --to oxssh://sshserver {p_rand} {p_top} 2>/tmp/ssh_push.log\""
    )
    ssh_push_log = client.succeed("cat /tmp/ssh_push.log")
    assert "OxSSH rich transport accepted" not in ssh_push_log, ssh_push_log
    assert sshserver.succeed(f"sha256sum {p_rand} | awk '{{print $1}}'").strip() == rand_sha

    sshserver.succeed("dd if=/dev/urandom of=/tmp/ssh_remote.bin bs=1M count=2 status=none")
    p_ssh_remote = sshserver.succeed("su - alice -c 'nix store add /tmp/ssh_remote.bin'").strip()
    ssh_remote_sha = sshserver.succeed(f"sha256sum {p_ssh_remote} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --from oxssh://sshserver {p_ssh_remote} 2>/tmp/ssh_pull.log\""
    )
    assert client.succeed(f"sha256sum {p_ssh_remote} | awk '{{print $1}}'").strip() == ssh_remote_sha

    # Strict rich-transport=true must never fall back to stock OpenSSH sshd
    client.fail(
        f"su - alice -c \"NIX_SSHOPTS='-oConnectTimeout=3' nix --debug copy --no-check-sigs --to 'oxssh://sshserver?rich-transport=true' {p_rand}\""
    )

    # 11. PermitRichTransport=false via NixOS specialisation (auto fallback + strict fail)
    oxserver.succeed("/run/current-system/specialisation/noRich/bin/switch-to-configuration test")
    oxserver.succeed("grep -q 'permit_rich_transport = false' /etc/oxssh/oxsshd.toml")
    oxserver.succeed("systemctl restart oxsshd.service")
    oxserver.wait_for_unit("oxsshd.service")
    oxserver.wait_for_open_port(22)

    client.succeed("dd if=/dev/urandom of=/tmp/norich.bin bs=1M count=1 status=none")
    p_norich = client.succeed("su - alice -c 'nix store add /tmp/norich.bin'").strip()
    norich_sha = client.succeed(f"sha256sum {p_norich} | awk '{{print $1}}'").strip()
    client.succeed(
        f"su - alice -c \"nix --debug copy --no-check-sigs --to oxssh://oxserver {p_norich} 2>/tmp/norich_auto.log\""
    )
    norich_log = client.succeed("cat /tmp/norich_auto.log")
    assert "OxSSH declined or unavailable" in norich_log, norich_log
    assert oxserver.succeed(f"sha256sum {p_norich} | awk '{{print $1}}'").strip() == norich_sha

    client.succeed("dd if=/dev/urandom of=/tmp/norich_strict.bin bs=1M count=1 status=none")
    p_norich_strict = client.succeed("su - alice -c 'nix store add /tmp/norich_strict.bin'").strip()
    client.fail(
        f"su - alice -c \"nix --debug copy --no-check-sigs --to 'oxssh://oxserver?rich-transport=true' {p_norich_strict}\""
    )

    # 12. Ensure oxsshd stayed healthy with no crash/panic in journal
    oxserver.succeed("systemctl is-active oxsshd.service")
    journal = oxserver.succeed("journalctl -u oxsshd.service --no-pager")
    assert "panicked at" not in journal, f"oxsshd panicked:\n{journal}"
  '';
}
