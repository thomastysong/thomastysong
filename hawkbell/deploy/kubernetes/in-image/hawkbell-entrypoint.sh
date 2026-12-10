#!/bin/sh
# Entrypoint wrapper for hawkbell's in-image hook mode (README.md, "In-image
# hook mode"). It starts the hawkbell daemon next to the image's own command so
# that the daemon's records go to the container's stdout, where the cluster's
# log agent collects them, then runs the command.
#
#   ENTRYPOINT ["/usr/local/share/hawkbell/hawkbell-entrypoint.sh"]
#   CMD ["sleep", "infinity"]          # or your workspace's own command
#
# The daemon runs as the container's user. Agents' hooks (`hawkbell hook`,
# registered in the image by `hawkbell hooks install --scope managed`) append to
# a spool under the daemon's data directory; the daemon re-detects with the
# full rule set and writes detections, health and inventory to stdout. Hook
# stdout is the agent's control channel, so hooks never write records there.
#
# A daemon that stops while it starts (a data directory it can not use, a
# configuration that does not load) stops the container here (the
# ENTRYPOINT form; see below for the devcontainer Feature), with the
# reason on stderr: without the daemon the hooks would spool to a directory
# nobody reads while the container looks healthy. The wrapper watches the
# daemon for HAWKBELL_START_WAIT seconds (default 1; start-up errors show
# within milliseconds) before it runs the command; a daemon that stops
# later is not noticed. HAWKBELL_DISABLE=1 runs the command without hawkbell.
#
# The wrapper runs only as the image's ENTRYPOINT. A Kubernetes pod that
# sets `command:` (or `docker run --entrypoint`) replaces it: no daemon
# starts and nothing says so. Use `args:` there, or name this script first
# in the command.
#
# The devcontainer Feature runs it differently (through
# hawkbell-feature-entrypoint.sh, HAWKBELL_ENTRYPOINT_FORM=feature): the
# devcontainer tooling starts each Feature entrypoint with no arguments as
# one line of its own start script and keeps the container running whatever
# it returns. There a daemon that stops while starting is reported, and the
# container goes on without the sensor.
#
# This is telemetry, not a tamper-proof control: anyone who can run commands
# in the container as its user can stop the daemon or edit what it reads.
# When the command exits the container stops and the daemon with it; records
# of the last second may be lost.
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
