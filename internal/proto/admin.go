package proto

import (
	"net/netip"
	"time"
)

// Admin API paths, served only on the server's local unix socket (ADR-0014).
const (
	AdminPathNodes    = "/nodes"
	AdminPathRemove   = "/nodes/remove"
	AdminPathRevoked  = "/revoked"
	AdminPathUnrevoke = "/revoked/remove"
	AdminPathExit     = "/nodes/exit"
	AdminPathRoutes   = "/nodes/routes"
	// AdminPathAdmin grants or withdraws admin rights; only on the
	// server's own socket (ADR-0037).
	AdminPathAdmin = "/nodes/admin"
	// Server key rotation (ADR-0036).
	AdminPathServerKeys       = "/server-keys"
	AdminPathServerKeysRotate = "/server-keys/rotate"
)

// AdminNode is one node as listed by the admin API.
type AdminNode struct {
	NodeID    string     `json:"node_id"`
	Hostname  string     `json:"hostname"`
	PublicKey string     `json:"public_key"`
	OverlayIP netip.Addr `json:"overlay_ip"`
	// OverlayIP6 is set if the server has an IPv6 overlay (ADR-0029).
	OverlayIP6 netip.Addr `json:"overlay_ip6,omitzero"`
	Endpoint   string     `json:"endpoint"`
	// AdvertiseExit: the node offers itself as an exit node;
	// ExitApproved: an administrator allowed it (ADR-0030).
	AdvertiseExit bool `json:"advertise_exit,omitempty"`
	ExitApproved  bool `json:"exit_approved,omitempty"`
	// AdvertisedRoutes are the subnets the node offers, ApprovedRoutes
	// those an administrator allowed (ADR-0033).
	AdvertisedRoutes []netip.Prefix `json:"advertised_routes,omitempty"`
	ApprovedRoutes   []netip.Prefix `json:"approved_routes,omitempty"`
	// Admin: the node may run admin commands through its agent (ADR-0037).
	Admin bool `json:"admin,omitempty"`
	// Tags select the node in access rules (ADR-0038).
	Tags []string `json:"tags,omitempty"`
	// KeyRotatedAt is when the node last rotated its key (ADR-0035).
	KeyRotatedAt time.Time `json:"key_rotated_at,omitzero"`
	Online       bool      `json:"online"`
	LastSeen     time.Time `json:"last_seen"`
	// RemoveAt is when the server removes the node if it stays offline
	// (--remove-after, ADR-0057); zero while online or without it.
	RemoveAt  time.Time `json:"remove_at,omitzero"`
	CreatedAt time.Time `json:"created_at"`
}

// AdminRemoveResponse reports the removed node and, if one was revoked along
// with it, the reusable auth key it had joined with.
type AdminRemoveResponse struct {
	AdminNode
	RevokedAuthKey string `json:"revoked_auth_key,omitempty"`
}

// AdminRemoveRequest removes a node, optionally banning its key.
type AdminRemoveRequest struct {
	Node   string `json:"node"` // node id, hostname or public key
	Revoke bool   `json:"revoke"`
}

// AdminExitRequest approves a node as exit node, or withdraws the
// approval (ADR-0030).
type AdminExitRequest struct {
	Node    string `json:"node"` // node id, hostname or public key
	Approve bool   `json:"approve"`
}

// AdminRoutesRequest sets the approved subnet routes of a node: Routes,
// or with All every route it offers now (ADR-0033). Neither clears them.
type AdminRoutesRequest struct {
	Node   string         `json:"node"`
	Routes []netip.Prefix `json:"routes"`
	All    bool           `json:"all"`
}

// AdminRevocation is one banned public key.
type AdminRevocation struct {
	PublicKey string    `json:"public_key"`
	NodeID    string    `json:"node_id"`
	Hostname  string    `json:"hostname"`
	RevokedAt time.Time `json:"revoked_at"`
}

// AdminUnrevokeRequest lifts a ban.
type AdminUnrevokeRequest struct {
	PublicKey string `json:"public_key"`
}

// Admin auth-key paths (ADR-0017).
const (
	AdminPathAuthKeys      = "/authkeys"
	AdminPathAuthKeyRevoke = "/authkeys/revoke"
)

// AdminAuthKey describes a managed auth key; the secret is never included.
type AdminAuthKey struct {
	ID          string    `json:"id"`
	Description string    `json:"description,omitempty"`
	Reusable    bool      `json:"reusable"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Uses        int       `json:"uses"`
	LastUsedBy  string    `json:"last_used_by,omitempty"`
	Revoked     bool      `json:"revoked"`
	State       string    `json:"state"` // one of the AuthKey* states
	AuthKeyGrants
}

// Auth key states reported in AdminAuthKey.State.
const (
	AuthKeyUsable  = "usable"
	AuthKeyRevoked = "revoked"
	AuthKeyExpired = "expired"
	AuthKeyUsed    = "used"
)

// AdminCreateAuthKeyRequest asks for a new key. ExpiresIn 0 means never.
type AdminCreateAuthKeyRequest struct {
	Reusable    bool          `json:"reusable"`
	ExpiresIn   time.Duration `json:"expires_in"`
	Description string        `json:"description,omitempty"`
	AuthKeyGrants
}

// AuthKeyGrants are what a node gets when it joins with the key
// (ADR-0042): tags for access rules, and approval of the exit-node offer
// and of the subnet routes it advertises inside ApproveRoutes (all of them
// with ApproveAllRoutes). They apply once, when the node is admitted;
// the node cannot ask for them.
type AuthKeyGrants struct {
	Tags             []string       `json:"tags,omitempty"`
	ApproveExit      bool           `json:"approve_exit,omitempty"`
	ApproveRoutes    []netip.Prefix `json:"approve_routes,omitempty"`
	ApproveAllRoutes bool           `json:"approve_all_routes,omitempty"`
}

// AdminCreateAuthKeyResponse returns the key string, exactly once. JoinCode
// bundles it with the server URL and certificate fingerprint; it is empty
// when the server was started without --url (ADR-0020).
type AdminCreateAuthKeyResponse struct {
	AdminAuthKey
	Key      string `json:"key"`
	JoinCode string `json:"join_code,omitempty"`
	// InstallCommand installs nimbus on a new machine and joins it, when
	// the server offers downloads (ADR-0044). It holds the join code only
	// for single-use keys; for reusable ones the script asks for it.
	InstallCommand string `json:"install_command,omitempty"`
}

// AdminRevokeAuthKeyRequest revokes a key by id.
type AdminRevokeAuthKeyRequest struct {
	ID string `json:"id"`
}

// AdminRoleRequest grants a node admin rights, or withdraws them
// (ADR-0037).
type AdminRoleRequest struct {
	Node  string `json:"node"` // node id, hostname or public key
	Admin bool   `json:"admin"`
}

// AdminServerKeys describes the server's keys and a rotation in progress
// (ADR-0036). TLS fields are empty unless the certificate is self-signed.
type AdminServerKeys struct {
	PublicKey          string    `json:"public_key"`
	PreviousPublicKey  string    `json:"previous_public_key,omitempty"`
	PreviousUntil      time.Time `json:"previous_until,omitzero"`
	TLSFingerprint     string    `json:"tls_fingerprint,omitempty"`
	NextTLSFingerprint string    `json:"next_tls_fingerprint,omitempty"`
	TLSSwitchAt        time.Time `json:"tls_switch_at,omitzero"`
}

// AdminRotateRequest starts a rotation of the server's X25519 key, its
// self-signed TLS key, or both. Old keys stay valid for Grace; a TLS
// rotation with Grace 0 switches at once, also to a key already pending.
type AdminRotateRequest struct {
	X25519 bool          `json:"x25519"`
	TLS    bool          `json:"tls"`
	Grace  time.Duration `json:"grace"`
}
