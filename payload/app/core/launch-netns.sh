#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
umask 077

HOST_NETNS="${CASTOM_HOST_NETNS:?Missing host namespace}"
EXPECTED_NETNS="${CASTOM_EXPECTED_NETNS:?Missing target namespace}"
NETWORK_MODE="${CASTOM_NETWORK_MODE:-socks}"
case "$NETWORK_MODE" in socks|tun) ;; *) echo "ERROR: invalid network mode"; exit 1 ;; esac

if [[ "$EUID" -eq 0 ]]; then
    echo "ERROR: browser must not run as root"
    exit 1
fi

CURRENT_NETNS="$(readlink /proc/self/ns/net)"

if [[ "$CURRENT_NETNS" != "$EXPECTED_NETNS" ||
      "$CURRENT_NETNS" == "$HOST_NETNS" ]]; then
    echo "ERROR: launcher is outside the expected NetNS"
    exit 1
fi

echo "PASS: launcher entered the expected NetNS"
echo "EXPECTED_NETNS=$EXPECTED_NETNS"

BROWSER="${CASTOM_BROWSER:-firefox}"
case "$BROWSER" in
    firefox) APP=org.mozilla.firefox; BROWSER_COMMAND=firefox ;;
    librewolf) APP=io.gitlab.librewolf-community; BROWSER_COMMAND=librewolf ;;
    *) echo "ERROR: unsupported browser"; exit 1 ;;
esac
APP_REF="app/$APP/x86_64/stable"
# shellcheck source=/dev/null
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh" "${1:?Missing profile name}"
BROWSER_PROFILE="$PROFILE_HOME/$BROWSER"
# This identifier is for the desktop shell only. The Flatpak app, browser
# executable, namespace, profile directory and private bus checks stay fixed.
WINDOW_APP_ID="$(/usr/bin/python3 -I -B "$CORE_DIR/desktop_identity.py" "$PROFILE_NAME" "$BROWSER")"


mkdir -p \
    "$PROFILE_HOME/.config" \
    "$PROFILE_HOME/.cache" \
    "$PROFILE_HOME/.local/share" \
    "$PROFILE_HOME/.local/state" \
    "$PROFILE_HOME/Downloads" \
    "$BROWSER_PROFILE"

if [[ "$BROWSER" == librewolf ]]; then
    TMP="$PROFILE_HOME/.cache/tmp"
    if [[ -L "$TMP" ]]; then
        echo "ERROR: redirected LibreWolf temporary directory"
        exit 1
    fi
    mkdir -p -- "$TMP"
    if [[ ! -d "$TMP" || "$(stat -c '%u %a' -- "$TMP")" != "$EUID 700" ]]; then
        echo "ERROR: unsafe LibreWolf temporary directory"
        exit 1
    fi
fi

echo "========== PREFLIGHT =========="
echo "APP=$APP"
echo "WINDOW_APP_ID=$WINDOW_APP_ID"
echo "PROFILE_HOME=$PROFILE_HOME"
echo "BROWSER_PROFILE=$BROWSER_PROFILE"
echo "TIMEZONE=$TIMEZONE"
echo "LOCALE=$LOCALE"
echo "HOST_NETNS=$HOST_NETNS"

if [[ "${XDG_SESSION_TYPE:-}" != "wayland" ]]; then
    echo "ERROR: Wayland session required"
    exit 1
fi

if [[ ! -S "${XDG_RUNTIME_DIR:?}/${WAYLAND_DISPLAY:?}" ]]; then
    echo "ERROR: Wayland socket not found"
    exit 1
fi

# Audio is an explicit host integration permission, not a network route.
# Do not expose it implicitly from the application's Flatpak metadata.
case "$AUDIO_PERMISSION" in
    yes)
        if [[ ! -S "$XDG_RUNTIME_DIR/pulse/native" ]]; then
            echo "ERROR: local PulseAudio/PipeWire-Pulse socket not found; disable audio in the profile or start the audio service"
            exit 1
        fi
        export PULSE_SERVER="unix:$XDG_RUNTIME_DIR/pulse/native"
        AUDIO_SOCKET=--socket=pulseaudio
        echo "Audio: host audio access enabled"
        ;;
    no)
        unset PULSE_SERVER
        AUDIO_SOCKET=--nosocket=pulseaudio
        echo "Audio: disabled"
        ;;
    *)
        echo "ERROR: invalid audio permission"
        exit 1
        ;;
esac

echo "========== BROWSER CONFIGURATION =========="

python3 "$CORE_DIR/profile.py" prefs "$PROFILE_NAME"

echo "========== START BROWSER =========="

PRIVATE_STORE="$(/usr/bin/python3 -I "$CORE_DIR/private-flatpak.py" store-path)"
# Variables in the inner shell expand inside Flatpak.
# shellcheck disable=SC2016
RUNNER=(/usr/bin/python3 -I "$CORE_DIR/private-flatpak.py" run-browser "$BROWSER" --user)
BUS_ARGS=(--no-session-bus)
if [[ "$BROWSER" == librewolf ]]; then
    RUNNER=(/usr/bin/python3 -I "$CORE_DIR/librewolf-portal.py" launch -- "${RUNNER[@]}")
    BUS_ARGS=(--session-bus --talk-name=org.freedesktop.portal.Flatpak --unset-env=GLYCIN_DISABLE_SANDBOX)
fi
exec "${RUNNER[@]}" \
    --sandbox \
    --share=network \
    --unshare=ipc \
    "${BUS_ARGS[@]}" \
    --no-a11y-bus \
    --nosocket=x11 \
    --nosocket=fallback-x11 \
    --nosocket=system-bus \
    --nosocket=session-bus \
    --nosocket=pcsc \
    --nosocket=cups \
    --socket=wayland \
    "$AUDIO_SOCKET" \
    --device=dri \
    --nofilesystem=host:reset \
    --filesystem="$PROFILE_HOME:rw" \
    --env=HOME="$PROFILE_HOME" \
    --env=XDG_CONFIG_HOME="$PROFILE_HOME/.config" \
    --env=XDG_CACHE_HOME="$PROFILE_HOME/.cache" \
    --env=XDG_DATA_HOME="$PROFILE_HOME/.local/share" \
    --env=XDG_STATE_HOME="$PROFILE_HOME/.local/state" \
    --env=TZ="$TIMEZONE" \
    --env=LANG="$LOCALE" \
    --env=LC_ALL="$LOCALE" \
    --env=LANGUAGE="${BROWSER_LANGUAGE//-/_}:${BROWSER_LANGUAGE%%-*}" \
    --env=MOZ_ENABLE_WAYLAND=1 \
    --env=GDK_BACKEND=wayland \
    --env=PROBE_PRIVATE_STORE="$PRIVATE_STORE" \
    --env=PROBE_EXPECTED_NETNS="$EXPECTED_NETNS" \
    --env=PROBE_HOST_NETNS="$HOST_NETNS" \
    --env=PROBE_AUDIO_PERMISSION="$AUDIO_PERMISSION" \
    --env=PROBE_NETWORK_MODE="$NETWORK_MODE" \
    --env=PROBE_APP="$APP" \
    --env=PROBE_APP_REF="$APP_REF" \
    --env=PROBE_BROWSER_COMMAND="$BROWSER_COMMAND" \
    --env=PROBE_WINDOW_APP_ID="$WINDOW_APP_ID" \
    --env=BROWSER_PROFILE="$BROWSER_PROFILE" \
    --cwd="$PROFILE_HOME" \
    --command=sh \
    -- -c '
        set -eu

        echo "========== SANDBOX PREFLIGHT =========="

        CURRENT_NETNS="$(readlink /proc/self/ns/net)"

        echo "SANDBOX_NETNS=$CURRENT_NETNS"

        if [ "$CURRENT_NETNS" = "$PROBE_HOST_NETNS" ]; then
            echo "ERROR: host network namespace"
            exit 1
        fi

        if [ "$CURRENT_NETNS" != "$PROBE_EXPECTED_NETNS" ]; then
            echo "ERROR: unexpected network namespace"
            exit 1
        fi

        echo "PASS: inherited expected network namespace"

        echo "========== NETWORK INTERFACES =========="
        cat /proc/net/dev

        INTERFACES="$(tail -n +3 /proc/net/dev |
            cut -d: -f1 |
            tr -d "[:blank:]" | LC_ALL=C sort | paste -sd, -)"

        case "$PROBE_NETWORK_MODE:$INTERFACES" in
            socks:lo|tun:lo,tun0) ;;
            *) echo "ERROR: unexpected network interfaces for $PROBE_NETWORK_MODE"
               printf "%s\\n" "$INTERFACES"; exit 1 ;;
        esac

        echo "PASS: exact network interfaces for $PROBE_NETWORK_MODE"

        APP_ID=$(awk '\''/^\[Application\]$/ { app=1; next }
            /^\[/ { app=0 }
            app && /^name=/ { sub(/^name=/,""); print }
        '\'' /.flatpak-info)
        if [ "$APP_ID" != "$PROBE_APP" ]; then
            echo "ERROR: wrong Flatpak app"; exit 1
        fi
        APP_PATH=$(sed -n "s/^app-path=//p" /.flatpak-info)
        RUNTIME_PATH=$(sed -n "s/^runtime-path=//p" /.flatpak-info)
        case "$APP_PATH" in
            "$PROBE_PRIVATE_STORE"/"$PROBE_APP_REF"/*/files) ;;
            *) echo "ERROR: unexpected browser deployment"; exit 1 ;;
        esac
        case "$RUNTIME_PATH" in
            "$PROBE_PRIVATE_STORE"/runtime/*/x86_64/*/*/files) ;;
            *) echo "ERROR: unexpected runtime deployment"; exit 1 ;;
        esac
        echo "PASS: independent browser and runtime"

        echo "========== IPV4 ROUTES =========="
        cat /proc/net/route

        echo "========== IPV6 ROUTES =========="
        cat /proc/net/ipv6_route

        if [ -S /run/dbus/system_bus_socket ]; then
            echo "ERROR: system bus socket is visible"
            exit 1
        fi
        if [ "$PROBE_APP" = io.gitlab.librewolf-community ]; then
            bus_id=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.GetId)
            if [ "$bus_id" != "$PROBE_BUS_ID" ] || [ -n "${GLYCIN_DISABLE_SANDBOX:-}" ]; then
                echo "ERROR: unexpected LibreWolf bus or Glycin override"
                exit 1
            fi
            echo "PASS: isolated LibreWolf portal bus"
        else
            if [ -S "${XDG_RUNTIME_DIR}/bus" ]; then
                echo "ERROR: session bus socket is visible"
                exit 1
            fi
            echo "PASS: session bus socket is absent"
        fi

        case "$PROBE_AUDIO_PERMISSION" in
            yes)
                case "${PULSE_SERVER:-}" in
                    unix:/run/flatpak/pulse/native|unix:"${XDG_RUNTIME_DIR}/pulse/native")
                        if [ ! -S "${PULSE_SERVER#unix:}" ]; then
                            echo "ERROR: expected audio socket missing inside Flatpak"
                            exit 1
                        fi
                        ;;
                    *) echo "ERROR: unexpected audio server inside Flatpak"; exit 1 ;;
                esac
                echo "PASS: local audio socket available inside Flatpak"
                ;;
            no)
                if [ -S /run/flatpak/pulse/native ] || [ -S "${XDG_RUNTIME_DIR}/pulse/native" ]; then
                    echo "ERROR: unexpected audio socket inside Flatpak"
                    exit 1
                fi
                echo "PASS: audio socket is absent"
                ;;
            *) echo "ERROR: invalid sandbox audio permission"; exit 1 ;;
        esac

        if [ "$PROBE_APP" != io.gitlab.librewolf-community ]; then
            export DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent/bus
        fi
        export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent/system_bus

        if [ "$BROWSER_PROFILE" != "$HOME/$PROBE_BROWSER_COMMAND" ] ||
           [ "$XDG_CONFIG_HOME" != "$HOME/.config" ] ||
           [ "$XDG_CACHE_HOME" != "$HOME/.cache" ] ||
           [ "$XDG_DATA_HOME" != "$HOME/.local/share" ] ||
           [ "$XDG_STATE_HOME" != "$HOME/.local/state" ]; then
            echo "ERROR: browser HOME or XDG directory mismatch"
            exit 1
        fi
        echo "HOME=$HOME"
        echo "XDG_CACHE_HOME=$XDG_CACHE_HOME"
        echo "BROWSER_PROFILE=$BROWSER_PROFILE"

        date "+%Y-%m-%d %H:%M:%S %Z %z"
        locale charmap
        if ! locale -a | awk -v want="$LANG" '\''
            function norm(s) { s=tolower(s); gsub(/[-.]/,"",s); return s }
            norm($0)==norm(want) { found=1 }
            END { exit !found }
        '\''; then
            echo "ERROR: requested locale not available inside Flatpak: $LANG"
            exit 1
        fi
        echo "PASS: requested Flatpak locale available"

        echo "========== BROWSER EXEC =========="

        case "$PROBE_APP:$PROBE_BROWSER_COMMAND" in
            org.mozilla.firefox:firefox|io.gitlab.librewolf-community:librewolf) ;;
            *) echo "ERROR: wrong browser command"; exit 1 ;;
        esac
        # Gecko uses the remoting name for its GTK program identity.
        # Keep the window app ID equal to the Flatpak-qualified desktop ID.
        export MOZ_APP_REMOTINGNAME="$PROBE_WINDOW_APP_ID"
        echo "WINDOW_APP_ID=$PROBE_WINDOW_APP_ID"
        exec "/app/bin/$PROBE_BROWSER_COMMAND" \
            --name="$PROBE_WINDOW_APP_ID" \
            --no-remote \
            --new-instance \
            --profile "$BROWSER_PROFILE" \
            about:blank
    '
