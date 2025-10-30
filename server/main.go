package main

import (
	"crypto/rsa"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"pbft/core"
	"pbft/proto"
	"pbft/utils"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
)

var (
	port        = flag.Int("port", 50051, "The server port")
	client_port = flag.Int("client_port", 50058, "The client listener port")
	redis_port  = flag.Int("redis_port", 6379, "The redis port")
)

func main() {
	flag.Parse()
	keyfile := fmt.Sprintf("keys/localhost:%d.private", *port)
	privateKey, err := utils.LoadPrivateKey(keyfile)
	if err != nil {
		log.Fatalf("Failed load private key %s: %v", keyfile, err)
	}
	log.Printf("Loaded private key %s", keyfile)

	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		log.Fatalf("Failed listen: %v", err)
	}
	s := grpc.NewServer()
	rdb := redis.NewClient(&redis.Options{Addr: fmt.Sprintf("localhost:%d", *redis_port), Password: "", DB: 0})
	defer rdb.Close()

	nodeId := fmt.Sprintf("localhost:%d", *port)
	clientAddress := fmt.Sprintf("localhost:%d", *client_port)
	peers := []string{"localhost:50051", "localhost:50052", "localhost:50053", "localhost:50054", "localhost:50055", "localhost:50056", "localhost:50057"}
	clientIDs := []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}

	numNodes := len(peers)
	f := (numNodes - 1) / 3
	log.Printf("Starting Linear PBFT Node %s. N=%d, f=%d\n", nodeId, numNodes, f)
	idx := *port % 10
	timeoutArg := idx * 100

	publicKeyMap := make(map[string]*rsa.PublicKey)
	for _, id := range append(peers, clientIDs...) {
		path := fmt.Sprintf("keys/%s.pub", id)
		publicKey, err := utils.LoadPublicKey(path)
		if err != nil {
			log.Fatalf("Failed load public key %s: %v", path, err)
		}
		publicKeyMap[id] = publicKey
		log.Printf("Loaded public key %s", path)
	}

	r := rand.New(rand.NewSource(time.Now().UnixNano()))

	ps := &core.PbftServer{
		RedisClient:          rdb,
		NodeId:               nodeId,
		Port:                 int64(*port),
		Peers:                peers,
		F:                    f,
		PrivateKey:           privateKey,
		PublicKeys:           publicKeyMap,
		ClientConn:           make(map[string]proto.ClientListenerClient),
		ClientLastReply:      make(map[string]int64),
		PrepareCollectors:    make(map[int64]*core.VoteCollector),
		CommitCollectors:     make(map[int64]*core.VoteCollector),
		Pending:              make(map[int64]*proto.Request),
		Connections:          make(map[string]proto.PbftClient),
		DebugLog:             make([]string, 0),
		DebugNewView:         make([]string, 0),
		ClientAddress:        clientAddress,
		LastExecSeq:          0,
		CurrentView:          0,
		Log:                  make(map[int64]*core.PbftLogEntry),
		ViewChangeCollectors: make(map[int64]*core.ViewChangeCollector),
		RequestTimeout:       2*time.Second + time.Duration(r.Intn(timeoutArg))*time.Millisecond,
		NewViewTimeout:       4*time.Second + time.Duration(r.Intn(500))*time.Millisecond,
	}
	primaryNode := ps.Peers[0]
	if ps.NodeId == primaryNode {
		log.Printf("[Node %s] I am Primary (View 0)\n", ps.NodeId)
		ps.State = core.Primary
	} else {
		log.Printf("[Node %s] I am Backup (View 0)\n", ps.NodeId)
		ps.State = core.Backup
	}

	for _, peer := range peers {
		conn, err := utils.Connect(peer)
		client := proto.NewPbftClient(conn)
		if err != nil {
			log.Printf("[Node %s] Cannot connect peer %s: %v\n", ps.NodeId, peer, err)
		}
		ps.Connections[peer] = client
	}

	conn, err := utils.Connect(ps.ClientAddress)
	if err != nil {
		log.Printf("[Node %s] WARNING: Cannot connect to client listener (%s): %v", ps.NodeId, ps.ClientAddress, err)
	} else {
		clientListener := proto.NewClientListenerClient(conn)
		ps.ClientConn[ps.ClientAddress] = clientListener
		log.Printf("[Node %s] Pre-connected to client listener (%s)", ps.NodeId, ps.ClientAddress)
	}
	proto.RegisterPbftServer(s, ps)
	log.Println("gRPC server created and registered")

	log.Println("Server listening at", lis.Addr())
	go func() {
		if err := s.Serve(lis); err != nil {
			log.Fatalf("Failed serve: %v", err)
		}
	}()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	<-sigs
	s.GracefulStop()
	log.Println("Interrupt received, server stopping...")

}
