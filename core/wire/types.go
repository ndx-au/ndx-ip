// SPDX-License-Identifier: Apache-2.0

package wire

const KindGenesisIdentityDoc Kind = 1

type GenesisIdentityDoc struct {
	_       struct{} `cbor:",toarray"`
	Salt    ID
	Initial Keys
}

const KindKeyRotation Kind = 2

type KeyRotation struct {
	_           struct{} `cbor:",toarray"`
	Device      ID
	Epoch       Positive
	Previous    ID
	Replacement Keys
}

const KindDeviceIncarnation Kind = 3

type DeviceIncarnation struct {
	_        struct{} `cbor:",toarray"`
	Device   ID
	Epoch    uint64
	Instance Nonce
	Binding  ID
}

const KindRootZoneKey Kind = 4

type RootZoneKey struct {
	_           struct{} `cbor:",toarray"`
	Zone        ID
	Anchors     Keys
	Predecessor Optional
}

const KindSiteOpKey Kind = 5

type SiteOpKey struct {
	_       struct{} `cbor:",toarray"`
	Zone    ID
	Subnet  uint16
	Signing Keys
}

const KindAuthorityLease Kind = 6

type AuthorityLease struct {
	_       struct{} `cbor:",toarray"`
	Cert    ID
	Rights  Rights
	Ceiling Scope
}

const KindSiteAuthorityCert Kind = 7

type SiteAuthorityCert struct {
	_        struct{} `cbor:",toarray"`
	Operator ID
	Zone     ID
	Subnet   uint16
	Ceiling  Scope
}

const KindRecoveryRecord Kind = 8

type RecoveryRecord struct {
	_         struct{} `cbor:",toarray"`
	Zone      ID
	Method    Method
	Successor ID
	Evidence  ID
}

const KindCapability Kind = 9

type Capability struct {
	_      struct{} `cbor:",toarray"`
	Lease  ID
	Parent Optional
	Holder ID
	Limits Scope
}

const KindRevocationTombstone Kind = 10

type RevocationTombstone struct {
	_          struct{} `cbor:",toarray"`
	Zone       ID
	TargetKind Kind
	Target     ID
	Through    uint64
	Reason     Withdrawal
}

const KindAuthorityCheckpoint Kind = 11

type AuthorityCheckpoint struct {
	_        struct{} `cbor:",toarray"`
	Zone     ID
	Previous Optional
	Floors   Floors
	Denied   IDs
}

const KindNetworkManifest Kind = 32

type NetworkManifest struct {
	_         struct{} `cbor:",toarray"`
	Zone      ID
	Network   ID
	Prefix    [6]byte
	Sites     Sites
	Mode      Mode
	Profile   Profile
	Minimum   Positive
	Directory Keys
	Relays    IDs
}

const KindIPNodeRecord Kind = 33

type IPNodeRecord struct {
	_           struct{} `cbor:",toarray"`
	Network     ID
	Subnet      uint16
	Device      ID
	Incarnation ID
	Label       Token
	Collision   uint16
	Address     Address
	TLS         ID
}

const KindTransportKeyBinding Kind = 34

type TransportKeyBinding struct {
	_        struct{} `cbor:",toarray"`
	Network  ID
	Device   ID
	Instance Nonce
	WG       ID
	Address  Address
}

const KindServiceRecord Kind = 35

type ServiceRecord struct {
	_        struct{} `cbor:",toarray"`
	Node     ID
	Name     Token
	Protocol Protocol
	Port     Port
	Actions  Verbs
	Class    Class
}

const KindServiceGrant Kind = 36

type ServiceGrant struct {
	_       struct{} `cbor:",toarray"`
	Lease   ID
	Service ID
	Client  ID
	Limits  Scope
}

const KindIPCapability Kind = 37

type IPCapability struct {
	_       struct{} `cbor:",toarray"`
	Base    Capability
	Grant   ID
	Service ID
}

const KindEndpointHint Kind = 38

type EndpointHint struct {
	_       struct{} `cbor:",toarray"`
	Binding ID
	IP      IP
	Port    Port
}

const KindRelayGrant Kind = 39

type RelayGrant struct {
	_       struct{} `cbor:",toarray"`
	Network ID
	Server  ID
	Device  ID
	PoP     PublicKey
	Peers   IDs
	Rate    Port
}

const KindPeerView Kind = 40

type PeerView struct {
	_          struct{} `cbor:",toarray"`
	Network    ID
	Viewer     ID
	Generation Positive
	Checkpoint ID
	Objects    IDs
	Routes     Routes
	Handles    Handles
}

const KindZoneDelta Kind = 41

type ZoneDelta struct {
	_          struct{} `cbor:",toarray"`
	Network    ID
	Previous   ID
	Checkpoint ID
	Add        IDs
	Remove     IDs
}

const KindZoneCheckpoint Kind = 42

type ZoneCheckpoint struct {
	_          struct{} `cbor:",toarray"`
	Network    ID
	Previous   Optional
	Checkpoint ID
	Live       IDs
}

const KindStaticBundle Kind = 43

type StaticBundle struct {
	_        struct{} `cbor:",toarray"`
	Manifest ID
	Snapshot ID
	Views    IDs
	Objects  IDs
}

const KindRelayProof Kind = 44

type RelayProof struct {
	_         struct{} `cbor:",toarray"`
	Challenge ID
	Grant     ID
	Exporter  ID
}

type Scope struct {
	_           struct{} `cbor:",toarray"`
	Audience    ID
	Resource    ID
	Actions     Verbs
	Consequence Class
	Locality    Locality
	Hops        Hops
}

type Floor struct {
	_       struct{} `cbor:",toarray"`
	Kind    Kind
	Subject ID
	Minimum uint64
}

type Site struct {
	_      struct{} `cbor:",toarray"`
	Subnet uint16
	Label  Token
	Cert   ID
}

type Route struct {
	_          struct{} `cbor:",toarray"`
	Device     ID
	Binding    ID
	Node       ID
	Capability ID
}

type Handle struct {
	_      struct{} `cbor:",toarray"`
	Device ID
	Server ID
	Value  Nonce
}

type PublicKey struct {
	_         struct{} `cbor:",toarray"`
	Algorithm Algorithm
	Data      []byte
}

type Signature struct {
	_         struct{} `cbor:",toarray"`
	Algorithm Algorithm
	Data      []byte
}

type Body struct {
	_        struct{} `cbor:",toarray"`
	Version  uint64
	Kind     Kind
	Suite    uint64
	Policy   Policy
	Issuer   ID
	Sequence uint64
	Start    uint64
	End      uint64
	Fields   any
}

type Record struct {
	_          struct{} `cbor:",toarray"`
	Body       Body
	Signatures []Signature
}

var prototypes = map[Kind]any{
	1:  GenesisIdentityDoc{},
	2:  KeyRotation{},
	3:  DeviceIncarnation{},
	4:  RootZoneKey{},
	5:  SiteOpKey{},
	6:  AuthorityLease{},
	7:  SiteAuthorityCert{},
	8:  RecoveryRecord{},
	9:  Capability{},
	10: RevocationTombstone{},
	11: AuthorityCheckpoint{},
	32: NetworkManifest{},
	33: IPNodeRecord{},
	34: TransportKeyBinding{},
	35: ServiceRecord{},
	36: ServiceGrant{},
	37: IPCapability{},
	38: EndpointHint{},
	39: RelayGrant{},
	40: PeerView{},
	41: ZoneDelta{},
	42: ZoneCheckpoint{},
	43: StaticBundle{},
	44: RelayProof{},
}

type (
	Kind       uint64
	Algorithm  uint64
	Policy     uint64
	ID         [32]byte
	Optional   [32]byte
	Nonce      [16]byte
	Address    [16]byte
	IP         []byte
	Positive   uint64
	Port       uint16
	Token      string
	Class      uint8
	Locality   uint8
	Hops       uint8
	Method     uint8
	Withdrawal uint8
	Mode       uint8
	Profile    uint8
	Protocol   uint8
	Keys       []PublicKey
	IDs        []ID
	Verbs      []Token
	Rights     []Kind
	Floors     []Floor
	Sites      []Site
	Routes     []Route
	Handles    []Handle
	Code       int
)

const (
	ProfileStandard Profile = 1
	ProfilePQStrict Profile = 2
)

const (
	Ed25519 Algorithm = iota + 1
	MLDSA65
	MLDSA87
)
const (
	PolicyEd25519 Policy = iota + 1
	PolicyMLDSA65
	PolicyMLDSA87
	PolicyDual
)
const (
	LIMIT Code = iota + 1
	ENCODING
	UNSUPPORTED
	POLICY
	SIGNATURE
	TRUST
	DENIED
	EQUIVOCATION
	ROLLBACK
	REVOKED
	STALE
	SCOPE
	REPLAY
	COLLISION
	UNAVAILABLE
)

type Error struct {
	Code    Code
	Message string
}

func (e *Error) Error() string    { return e.Code.String() + ": " + e.Message }
func Fail(c Code, s string) error { return &Error{c, s} }
func (c Code) String() string {
	if c < 1 || c > 15 {
		return "UNKNOWN"
	}
	return [...]string{"", "LIMIT", "ENCODING", "UNSUPPORTED", "POLICY", "SIGNATURE", "TRUST", "DENIED", "EQUIVOCATION", "ROLLBACK", "REVOKED", "STALE", "SCOPE", "REPLAY", "COLLISION", "UNAVAILABLE"}[c]
}

func (b Body) ValidAt(now uint64) error { return b.ValidDuring(now, now) }
func (b Body) ValidDuring(lo, hi uint64) error {
	if lo > hi || lo < b.Start || hi >= b.End {
		return Fail(STALE, "outside validity")
	}
	return nil
}

func (b Body) Within(p Body) bool { return b.Start >= p.Start && b.End <= p.End }
