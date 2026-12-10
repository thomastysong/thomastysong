#!/bin/sh
# devcontainer Feature install script (runs as root at image build).
# SKETCH, UNTESTED with the devcontainer CLI; the layout it creates is the one
# Dockerfile.example builds, which test/e2e/container_test.go runs.
# Options arrive as upper-case environment variables (VERSION, SHA256, URL,
# AGENTS); _REMOTE_USER is the user the workspace runs as.
set -eu

VERSION=${VERSION:-0.1.0}
URL=${URL:-https://downloads.example.com/hawkbell}
AGENTS=${AGENTS:-claude-code,codex,gemini-cli,copilot-cli}
USER_NAME=${_REMOTE_USER:-root}

echo "${SHA256:-}" | grep -Eq '^[0-9a-f]{64}$' || { echo "hawkbell feature: set the sha256 option" >&2; exit 1; }
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) echo "hawkbell feature: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
if command -v curl >/dev/null 2>&1; then
	curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp" "$URL/$VERSION/hawkbell_linux_$arch"
else
	wget -q --https-only -O "$tmp" "$URL/$VERSION/hawkbell_linux_$arch"
fi
got=$(sha256sum "$tmp" | cut -d' ' -f1)
[ "$got" = "$SHA256" ] || { echo "hawkbell feature: SHA-256 mismatch: got $got" >&2; exit 1; }
install -m 0755 "$tmp" /usr/local/bin/hawkbell

/usr/local/bin/hawkbell hooks install --scope managed --binary /usr/local/bin/hawkbell --agents "$AGENTS"

install -d -m 0755 /etc/hawkbell /usr/local/share/hawkbell
if [ ! -e /etc/hawkbell/hawkbell.yaml ]; then
	printf 'data_dir: /var/lib/hawkbell/data\noutput:\n  stdout: true\n' >/etc/hawkbell/hawkbell.yaml
	chmod 0644 /etc/hawkbell/hawkbell.yaml
fi
# The daemon runs as the workspace user when the container does not run as
# root; give that user the directory its data directory is created in. The
# data directory is one level below so that a volume mounted here (which
# belongs to root, mode 0777, when a kubelet creates it) works as well.
install -d -m 0700 /var/lib/hawkbell
uid=$(id -u "$USER_NAME" 2>/dev/null || echo 0)
gid=$(id -g "$USER_NAME" 2>/dev/null || echo 0)
chown "$uid:$gid" /var/lib/hawkbell

here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/hawkbell-entrypoint.sh" ]; then
	install -m 0755 "$here/hawkbell-entrypoint.sh" /usr/local/share/hawkbell/hawkbell-entrypoint.sh
else
	cat >/usr/local/share/hawkbell/hawkbell-entrypoint.sh <<'EOF'
#!/bin/sh
set -eu

HAWKBELL=${HAWKBELL_BIN:-/usr/local/bin/hawkbell}
if [ "${HAWKBELL_DISABLE:-0}" != 1 ] && [ -x "$HAWKBELL" ]; then
	"$HAWKBELL" run --config "${HAWKBELL_CONFIG:-/etc/hawkbell/hawkbell.yaml}" --log-format json &
	pid=$!
	sleep "${HAWKBELL_START_WAIT:-1}"
	# Gone, or exited and not yet collected by this shell (state Z).
	if ! kill -0 "$pid" 2>/dev/null || grep -q '^[0-9]* (.*) Z ' "/proc/$pid/stat" 2>/dev/null; then
		code=0
		wait "$pid" || code=$?
		if [ "${HAWKBELL_ENTRYPOINT_FORM:-}" = feature ]; then
			echo "hawkbell-entrypoint: the hawkbell daemon stopped while starting (exit $code); its own message is above. The container keeps running WITHOUT the sensor (a devcontainer Feature cannot stop it): the agents' hooks spool to a directory nothing reads. Fix the cause and restart the container; HAWKBELL_DISABLE=1 starts it without hawkbell." >&2
			exit 1
		fi
		echo "hawkbell-entrypoint: the hawkbell daemon stopped while starting (exit $code); its own message is above. Stopping the container instead of running it without the sensor. HAWKBELL_DISABLE=1 runs the command without hawkbell." >&2
		exit 1
	fi
fi
exec "$@"
EOF
	chmod 0755 /usr/local/share/hawkbell/hawkbell-entrypoint.sh
fi
# The Feature's entrypoint (devcontainer-feature.json). The devcontainer
# tooling runs it with no arguments as one line of its own start script and
# keeps the container running whatever it returns, so the wrapper is told
# that it cannot stop the container and says so if the daemon fails.
cat >/usr/local/share/hawkbell/hawkbell-feature-entrypoint.sh <<'FEATURE'
#!/bin/sh
HAWKBELL_ENTRYPOINT_FORM=feature exec "$(dirname "$0")/hawkbell-entrypoint.sh"
FEATURE
chmod 0755 /usr/local/share/hawkbell/hawkbell-feature-entrypoint.sh
echo "hawkbell feature: installed hawkbell $VERSION; hooks registered for $AGENTS"
