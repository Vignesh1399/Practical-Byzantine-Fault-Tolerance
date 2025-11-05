package core

import (
	"crypto/rsa"
	"pbft/proto"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type ServerState int
type RequestState int

const (
	Backup ServerState = iota
	Primary
	ViewChanging
	Dead
	Starting
)

const (
	NoStatus RequestState = iota
	PrePrepared
	Prepared
	Committed
	Executed
)

func (s RequestState) String() string {
	switch s {
	case NoStatus:
		return "No Status"
	case PrePrepared:
		return "PrePrepared"
	case Prepared:
		return "Prepared"
	case Committed:
		return "Committed"
	case Executed:
		return "Executed"
	default:
		return "Unknown"
	}
}

func (s ServerState) String() string {
	switch s {
	case Backup:
		return "Backup"
	case Primary:
		return "Primary"
	case ViewChanging:
		return "ViewChanging"
	case Dead:
		return "Dead"
	case Starting:
		return "Starting"
	default:
		return "Unknown"
	}
}

func IsDead(state ServerState) bool {
	return state == Dead
}

type PbftLogEntry struct {
	SequenceNumber int64
	State          RequestState
	View           int64
	Digest         []byte
	Request        *proto.Request
	PrePrepare     *proto.PrePrepareRequest
	PrepareCert    *proto.PrepareCertificate
	CommitCert     *proto.CommitCertificate
}

type VoteCollector struct {
	mu                       sync.Mutex
	prepareVotes             map[string]*proto.PrepareRequest
	commitVotes              map[string]*proto.CommitRequest
	optimisticTimer          *time.Timer
	optimisticTimeoutExpired bool // Flag set by timeout handler
	tookOptimisticPath       bool // Flag set when optimistic path is taken
}

type ViewChangeCollector struct {
	mu    sync.Mutex
	votes map[string]*proto.ViewChangeRequest
}

type PbftServer struct {
	proto.UnimplementedPbftServer
	RedisClient *redis.Client

	Mu                  sync.RWMutex
	PrepareCollectorsMu sync.RWMutex
	CommitCollectorsMu  sync.RWMutex
	LogMu               sync.RWMutex

	NodeId      string
	Port        int64
	Peers       []string
	Connections map[string]proto.PbftClient

	PrivateKey *rsa.PrivateKey
	PublicKeys map[string]*rsa.PublicKey

	ClientConnMu    sync.Mutex
	ClientConn      map[string]proto.ClientListenerClient
	ClientAddress   string
	ClientLastReply map[string]int64

	State          ServerState
	CurrentView    int64
	SequenceNumber int64
	Log            map[int64]*PbftLogEntry
	F              int // number of faulty nodes

	PrepareCollectors map[int64]*VoteCollector
	CommitCollectors  map[int64]*VoteCollector

	ExecMu      sync.Mutex
	LastExecSeq int64

	DebugLog     []string
	DebugNewView []string

	ViewChangeCollectorsMu sync.RWMutex
	ViewChangeCollectors   map[int64]*ViewChangeCollector

	requestTimer   *time.Timer
	RequestTimeout time.Duration

	newViewTimer   *time.Timer
	NewViewTimeout time.Duration

	OptimisticTimeout time.Duration // Timeout for waiting for 3f+1 votes in optimistic phase

	// Byzantine attack configuration
	AttackMu          sync.RWMutex
	InvalidSignature  bool
	Crash             bool
	InDark            map[string]bool
	Timing            bool
	TimingDelay       time.Duration
	Equivocation      bool
	EquivocationNodes []string
}
