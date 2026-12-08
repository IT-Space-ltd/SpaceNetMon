#!/bin/sh
set -eu
build="$(sw_vers -buildVersion 2>/dev/null || echo unknown)"
version="$(sw_vers -productVersion 2>/dev/null || echo unknown)"
collected="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}
emit() {
    label="$1"; program="$2"; source_file="$3"
    elabel="$(json_escape "$label")"
    eprogram="$(json_escape "$program")"
    efile="$(json_escape "$source_file")"
    printf '{"label":"%s","program":"%s","source_file":"%s","os_build":"%s","os_version":"%s","collected_at":"%s"}\n' "$elabel" "$eprogram" "$efile" "$build" "$version" "$collected"
}
for dir in /System/Library/LaunchDaemons /System/Library/LaunchAgents /Library/LaunchDaemons /Library/LaunchAgents "$HOME/Library/LaunchAgents"; do
    [ -d "$dir" ] || continue
    for plist in "$dir"/*.plist; do
        [ -f "$plist" ] || continue
        label="$(/usr/libexec/PlistBuddy -c 'Print :Label' "$plist" 2>/dev/null || true)"
        program="$(/usr/libexec/PlistBuddy -c 'Print :Program' "$plist" 2>/dev/null || true)"
        if [ -z "$program" ]; then
            program="$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$plist" 2>/dev/null || true)"
        fi
        [ -n "$label" ] && emit "$label" "$program" "$plist"
    done
done
