# LibreWolf Wayland / Glycin release blocker

The 6.1-rc1 desktop qualification is **not accepted**. The private
LibreWolf 162.0.1-1 deployment (Freedesktop Platform 26.08, Flatpak
1.18.6) passed version and offline headless screenshot checks. An isolated
Wayland launch with a new profile and no controller, network or audio
reproduced exit 139. GTK reported an icon loading assertion after
Glycin's `flatpak-spawn --sandbox --watch-bus ... glycin-svg` exited 1.
The profile's private temporary directory already existed. This isolates
the failure to the graphical runtime's sandboxed image-loader path,
rather than the proxy, TUN implementation or an existing browser profile.

The current launcher intentionally excludes the desktop D-Bus. Glycin
inside Flatpak expects Flatpak Portal for a second sandbox. Connecting
the browser to the real desktop bus, permitting arbitrary host spawning,
or disabling the Glycin loader sandbox is not an acceptable production
fix.

## One disposable experiment

From the source checkout, as the logged-in Wayland user:

```sh
python3 -I -B experiments/release/check_librewolf_portal.py \
    "$HOME/main/castom_firefox/rc4"
```

This checks the private installed LibreWolf and runtime, starts a local
D-Bus daemon with no activation directories or desktop services, and
starts the distribution's Flatpak Portal under the normal user inside a
new offline network and PID namespace. It gives the browser filtered
access to **only the local bus**, verifies its bus ID, checks that a
nested offline child uses the private store and cannot see the disposable
browser profile, and opens `about:blank` in a temporary Wayland profile.
No existing managed session, configuration, binary authorization or
installed application payload is changed. The window closes automatically
after the bounded observation period; terminating the PID namespace init
reaps remaining descendants.

The operator must confirm whether the blank LibreWolf window was visible.
A timeout or a nested child proof alone cannot attest the window. The
Glycin sandbox launch must also be present in the local portal log.
A missing tool, assertion, unsupported platform feature or ambiguous
result must not be interpreted as a pass.

**This experiment is not a production launcher.** The stock portal's
method surface is broader than Glycin requires. Even if this succeeds,
a production implementation must constrain the allowed portal operations
and child permissions, prove lifecycle and namespace inheritance, and
prevent access to unrelated files, services and the host network.
No automatic fallback to the host bus or unsandboxed loaders is permitted.

The CLI script and its non-desktop tests run outside the release payload:

```sh
cd experiments/release
python3 -B -m unittest -v test_librewolf_portal_probe
```

References:

- [Glycin sandbox mechanisms](https://gnome.pages.gitlab.gnome.org/glycin/libglycin/enum.SandboxSelector.html)
- [Flatpak command reference](https://docs.flatpak.org/en/latest/flatpak-command-reference.html)
- [Flatpak 1.18.6 portal implementation](https://github.com/flatpak/flatpak/blob/1.18.6/portal/flatpak-portal.c)
