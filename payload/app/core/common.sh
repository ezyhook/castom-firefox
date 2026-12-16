#!/usr/bin/env bash
# shellcheck shell=bash
# Variables are consumed by launch-netns.sh after source.
# shellcheck disable=SC2034
umask 077
if [[ "$EUID" -eq 0 ]]; then echo "ERROR: run as normal user" >&2; exit 1; fi
CORE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT="$(dirname -- "$(dirname -- "$CORE_DIR")")"
PROFILE_NAME="${1:?Missing profile name}"
SETTINGS="$(python3 "$CORE_DIR/profile.py" read "$PROFILE_NAME")" || exit 1
mapfile -t PROFILE_SETTINGS <<< "$SETTINGS"
[[ "${#PROFILE_SETTINGS[@]}" == 7 ]] || exit 1
PROFILE_HOME="${PROFILE_SETTINGS[0]}"
GATEWAY_PORT="${PROFILE_SETTINGS[1]}"
TIMEZONE="${PROFILE_SETTINGS[2]}"
LOCALE="${PROFILE_SETTINGS[3]}"
BROWSER_LANGUAGE="${PROFILE_SETTINGS[4]}"
PROXY_ID="${PROFILE_SETTINGS[5]}"
AUDIO_PERMISSION="${PROFILE_SETTINGS[6]}"
NS="castom-firefox4-$PROFILE_NAME"
RUNTIME="${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR is not set}"
SOCKET_DIR="$RUNTIME/$NS"
# shellcheck disable=SC2034
SOCKET="$SOCKET_DIR/singbox.sock"
