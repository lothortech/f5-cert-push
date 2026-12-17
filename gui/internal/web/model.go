package web

// What the tool's --json documents look like, as far as the pages need (schema 1; unknown fields are ignored).

type Envelope struct {
	Schema    int          `json:"schema"`
	Version   string       `json:"version"`
	Action    string       `json:"action"`
	Mode      string       `json:"mode"`
	Started   string       `json:"started"`
	Finished  string       `json:"finished"`
	Duration  int          `json:"duration_seconds"`
	ExitCode  int          `json:"exit_code"`
	Status    string       `json:"status"`
	Errors    []string     `json:"errors"`
	Warnings  []string     `json:"warnings"`
	Results   []Result     `json:"results"`
	Deploys   []Deploy     `json:"deployments"`
	AllBigips []Bigip      `json:"all_bigips"`
	BackupDir string       `json:"backup_dir_local"`
	Config    string       `json:"config"`
	CertFiles []CertFiles  `json:"certs"`
	Backups   []Backup     `json:"backups"`
	Certs     []CertInfo   `json:"certificates"`
	Bigips    []Discovered `json:"bigips"`
}

type Result struct {
	Job        string `json:"job"`
	Deployment string `json:"deployment"`
	Bigip      string `json:"bigip"`
	Result     string `json:"result"`
	ExitCode   int    `json:"exit_code"`
	Message    string `json:"message"`
	BackupSet  string `json:"backup_set"`
}

type Bigip struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	Partition string `json:"partition"`
}

type Deploy struct {
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	Env         string   `json:"env"`
	Certificate string   `json:"certificate"`
	Prefix      string   `json:"prefix"`
	Bigips      []Bigip  `json:"bigips"`
	Profiles    []string `json:"profiles"`
	ServerProf  []string `json:"server_profiles"`
	Verify      []string `json:"verify"`
}

type CertInfo struct {
	Name     string `json:"name"`
	Status   string `json:"status"`
	Subject  string `json:"subject"`
	NotAfter string `json:"not_after"`
	DaysLeft *int   `json:"days_left"`
}

// RunRecord is a file in the tool's _runs folder.
type RunRecord struct {
	Schema   int      `json:"schema"`
	Mode     string   `json:"mode"`
	Trigger  string   `json:"trigger"`
	User     string   `json:"user"`
	Started  string   `json:"started"`
	Finished string   `json:"finished"`
	ExitCode int      `json:"exit_code"`
	Status   string   `json:"status"`
	Results  []Result `json:"results"`
	Errors   []string `json:"errors"`
}

// The --discover document: its "bigips" array.
type DiscoverDoc struct {
	Bigips []Discovered `json:"bigips"`
}

type Discovered struct {
	Name           string        `json:"name"`
	Host           string        `json:"host"`
	Read           bool          `json:"read"`
	Version        string        `json:"version"`
	Failover       string        `json:"failover"`
	Device         string        `json:"device"`
	Groups         []DeviceGroup `json:"device_groups"`
	ClientSSL      []SSLProfile  `json:"client_ssl"`
	ServerSSL      []SSLProfile  `json:"server_ssl"`
	Certificates   []DiscCert    `json:"certificates"`
	Unused         []DiscCert    `json:"unused_certificates"`
	KeptVersions   int           `json:"kept_versions"`
	DefaultEntries int           `json:"default_client_entries"`
}

type DeviceGroup struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	AutoSync string   `json:"auto_sync"`
	Status   string   `json:"status"`
	Members  []string `json:"members"`
}

type SSLProfile struct {
	Profile     string `json:"profile"`
	Entry       string `json:"entry"`
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	Key         string `json:"key"`
	Virtuals    []VS   `json:"virtual_servers"`
}

type VS struct {
	Name        string `json:"name"`
	Destination string `json:"destination"`
}

type DiscCert struct {
	Name    string `json:"name"`
	CN      string `json:"cn"`
	Expires string `json:"expires"`
}

// CertFiles are the file locations a [cert:NAME] section names (never their contents).
type CertFiles struct {
	Name      string `json:"name"`
	Cert      string `json:"cert"`
	Key       string `json:"key"`
	Chain     string `json:"chain"`
	Fullchain string `json:"fullchain"`
	LEDir     string `json:"le_dir"`
}

type Backup struct {
	Deployment string `json:"deployment"`
	Bigip      string `json:"bigip"`
	Set        string `json:"set"`
	Files      *int   `json:"files"`
	Where      string `json:"where"`
}
