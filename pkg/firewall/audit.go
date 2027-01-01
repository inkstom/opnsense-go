package firewall

// Audit is a rule's audit field (OPNsense 26.7.4 and later). Only
// UserData.Note is writable; OPNsense keeps the created/updated entries
// itself, so they are not modelled.
type Audit struct {
	UserData AuditUserData `json:"userdata"`
}

type AuditUserData struct {
	Note string `json:"note"`
}
