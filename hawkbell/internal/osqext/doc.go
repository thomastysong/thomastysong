// Package osqext is hawkbell's osquery extension: it exposes the local state
// database (internal/state) as osquery tables, one per state.Tables entry,
// named hawkbell_<name>, so Fleet policies, labels and reports can use them.
//
// # Tables only
//
// The extension serves tables and nothing else. It hosts no collector, no
// scanner and no detection: osquery tears an extension down within seconds
// of its own worker restarting (measured: 3 s after a watchdog kill), so
// anything stateful placed here would lose its state whenever osquery does.
// The daemon writes the state database; this process only reads it.
//
// # Compared with auto table construction
//
// The same tables can be had with no extension through
// state.ATCConfig. The extension adds typed columns (numbers compare as
// numbers), constraint pushdown for equality and time ranges, and reads that
// cost what the query needs instead of materialising the table. Queries
// written for ATC (CAST around numbers, text comparison of timestamps) work
// unchanged against the extension.
//
// # Behaviour worth knowing
//
//   - The database is opened read-only (SQLite mode=ro) and never created. It
//     is reopened when the file at the path is a different file than before
//     or its mode has changed. The owner of the file and the owner and mode
//     of its directory are checked when it is opened, not on every query.
//   - A missing database yields zero rows, not an error, exactly like ATC: a
//     sensor that is not installed must make "is the sensor healthy" policies
//     fail rather than leave the host without a policy result. Policies must
//     therefore include the heartbeat guard (state.PolicySQL).
//   - A database that is there but cannot be used (damaged, not a regular
//     file, or writable by an account other than its owner) also yields zero
//     rows, for the same reason: Fleet records an errored policy query as no
//     response and an errored label query as non-membership, so an error
//     would keep the host out of every problem label. The reason is logged
//     through Logf, at most once per ten minutes per reason. Only a query
//     the caller cancelled, or a fault inside the extension, is an error.
//   - A database written by an older or newer hawkbell is served as far as it
//     goes: unknown columns read as empty.
//   - Once per start the extension asks osquery for system_info.uuid and
//     writes it to the host id file (mode 0644), so every hawkbell process
//     stamps events with the host id Fleet knows. On hosts without firmware
//     ids osquery invents that id and keeps it in its own database; no other
//     process can derive it.
//   - Generate never panics into osquery-go: panics become query errors.
package osqext
