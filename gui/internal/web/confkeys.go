package web

import "strings"

// keyHelp is the one-line meaning shown beside a setting. docs/CONFIGURATION.md has the full text; the tool's
// own --validate is what decides whether a setting is allowed, so a key missing here is still accepted.
var keyHelp = map[string]string{
	"defaults.keep":                      "Backup sets and certificate versions to keep per certificate on each BIG-IP (0 = never prune).",
	"defaults.backup_dir_remote":         "Folder on the BIG-IP for backups.",
	"defaults.backup_dir_local":          "Folder on this server for the verified copy of every backup (also holds the run records).",
	"defaults.run_records":               "How many run records to keep (0 = off).",
	"defaults.run_record_mode":           "File mode of run records: 0600 (default), 0640 or 0644, so the web interface can read what cron or certbot wrote.",
	"defaults.strict_host_key_checking":  "yes: the BIG-IP's SSH host key must already be known. accept-new: trust it the first time, then pin it.",
	"defaults.known_hosts_file":          "Use this known_hosts file instead of the default.",
	"defaults.connect_timeout":           "Seconds to wait for the SSH connection.",
	"defaults.remote_timeout":            "Longest any single step on the BIG-IP may run, in seconds.",
	"defaults.connection_reuse":          "Reuse one SSH connection for all the steps of a job.",
	"defaults.remote_lock_stale_minutes": "Minutes after which an un-renewed lock on the BIG-IP is taken over.",
	"defaults.min_days_valid":            "Refuse a certificate that expires within this many days.",
	"defaults.auto_rollback":             "Put everything back automatically if a check fails after the switch.",
	"defaults.verify_unreachable":        "warn or fail when a verify endpoint gives no TLS answer.",
	"defaults.verify_from":               "f5: probe from the BIG-IP; local: probe from this server.",
	"defaults.chain_check":               "off, warn or fail: must the certificate verify against the chain?",
	"defaults.fixed_names":               "Also keep the four fixed-name objects (cert, chain, fullchain, privkey).",
	"defaults.allow_standby":             "Permit deploying to a BIG-IP that reports STANDBY.",
	"defaults.sync":                      "auto: synchronise an HA pair after a deploy; no: never.",
	"defaults.sync_timeout":              "Seconds to wait for the pair to report In Sync.",
	"defaults.log_file":                  "Append a timestamped log of every run here.",
	"defaults.lock_dir":                  "Where the per-BIG-IP lock lives.",
	"f5.host":                            "Management address or host name of the BIG-IP.",
	"f5.port":                            "SSH port (default 22).",
	"f5.user":                            "SSH account (default root).",
	"f5.ssh_key":                         "Private key file used for this BIG-IP.",
	"f5.partition":                       "The BIG-IP partition that holds the certificates and profiles (default Common).",
	"f5.sync_group":                      "The device group to synchronise, if the unit is in more than one.",
	"cert.le_dir":                        "A certbot live/<domain> folder; fills in cert, key, chain and fullchain.",
	"cert.cert":                          "Path of the leaf certificate (exactly one certificate).",
	"cert.key":                           "Path of the unencrypted private key.",
	"cert.chain":                         "Path of the intermediate certificates (optional).",
	"cert.fullchain":                     "Path of the leaf followed by the intermediates.",
	"cert.object_prefix":                 "The name used for the objects on the BIG-IP (default: the section name).",
	"cert.min_days_valid":                "Override of the default for this certificate.",
	"cert.chain_check":                   "Override of the default for this certificate.",
	"deploy.f5":                          "BIG-IP name(s); repeat the line or separate with commas. List both units of an HA pair.",
	"deploy.cert":                        "The [cert:] section to deploy.",
	"deploy.profile":                     "client-ssl profile to update (NAME, NAME:ENTRY or /Partition/NAME). Repeat for several.",
	"deploy.server_profile":              "server-ssl profile to update with the same certificate. Repeat for several.",
	"deploy.verify":                      "host:port to connect to afterwards to confirm the new certificate is served. Repeatable.",
	"deploy.verify_from":                 "f5 or local.",
	"deploy.env":                         "A label to select deployments with --env.",
	"deploy.enabled":                     "no skips the deployment even with --all.",
	"deploy.keep":                        "Override of the default for this deployment.",
	"deploy.auto_rollback":               "Override of the default for this deployment.",
	"deploy.fixed_names":                 "Override of the default for this deployment.",
	"deploy.verify_unreachable":          "Override of the default for this deployment.",
	"deploy.sync":                        "Override of the default for this deployment.",
}

// sectionKind is "f5" for "f5:lab" and "defaults" for "defaults".
func sectionKind(name string) string {
	if i := strings.IndexByte(name, ':'); i >= 0 {
		return name[:i]
	}
	return name
}

func confHelp(section, key string) string { return keyHelp[sectionKind(section)+"."+key] }
