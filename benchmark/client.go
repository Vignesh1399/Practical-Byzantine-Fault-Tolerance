package main

import (
	"context"
	"crypto/rsa"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"pbft/proto"
	"pbft/utils"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Reuse ClientServer and ClientInstance from client package
type ClientServer struct {
	proto.UnimplementedClientListenerServer
	Clients    map[string]*ClientInstance
	ListenAddr string
	nodeKeys   map[string]*rsa.PublicKey
	Mu         sync.RWMutex
}

type ClientInstance struct {
	Id              string
	Timeout         time.Duration
	PrivateKey      *rsa.PrivateKey
	Mu              sync.RWMutex
	PendingRequests map[int64]chan *proto.Reply
	CurrentView     int64
}

var timestampCounter int64

func getUniqueTimestamp() int64 {
	return atomic.AddInt64(&timestampCounter, 1)
}

// BenchmarkTransaction represents a parsed transaction from the benchmark CSV
type BenchmarkTransaction struct {
	txType string // bal, dc, ts, amg, wc
	name1  string
	name2  string
	value  int64
}

// Parse benchmark transaction from CSV format: bal,name or dc,name,value etc.
func parseBenchmarkTransaction(record []string) (BenchmarkTransaction, error) {
	if len(record) == 0 || record[0] == "" {
		return BenchmarkTransaction{}, fmt.Errorf("empty transaction record")
	}

	txType := strings.TrimSpace(record[0])

	switch txType {
	case "bal":
		// bal,name
		if len(record) < 2 {
			return BenchmarkTransaction{}, fmt.Errorf("bal transaction requires name")
		}
		return BenchmarkTransaction{
			txType: "bal",
			name1:  strings.TrimSpace(record[1]),
		}, nil
	case "dc":
		// dc,name,value
		if len(record) < 3 {
			return BenchmarkTransaction{}, fmt.Errorf("dc transaction requires name and value")
		}
		value, err := strconv.ParseInt(strings.TrimSpace(record[2]), 10, 64)
		if err != nil {
			return BenchmarkTransaction{}, fmt.Errorf("invalid value in dc transaction: %v", err)
		}
		return BenchmarkTransaction{
			txType: "dc",
			name1:  strings.TrimSpace(record[1]),
			value:  value,
		}, nil
	case "ts":
		// ts,name,value
		if len(record) < 3 {
			return BenchmarkTransaction{}, fmt.Errorf("ts transaction requires name and value")
		}
		value, err := strconv.ParseInt(strings.TrimSpace(record[2]), 10, 64)
		if err != nil {
			return BenchmarkTransaction{}, fmt.Errorf("invalid value in ts transaction: %v", err)
		}
		return BenchmarkTransaction{
			txType: "ts",
			name1:  strings.TrimSpace(record[1]),
			value:  value,
		}, nil
	case "amg":
		// amg,name1,name2
		if len(record) < 3 {
			return BenchmarkTransaction{}, fmt.Errorf("amg transaction requires two names")
		}
		return BenchmarkTransaction{
			txType: "amg",
			name1:  strings.TrimSpace(record[1]),
			name2:  strings.TrimSpace(record[2]),
		}, nil
	case "wc":
		// wc,name,value
		if len(record) < 3 {
			return BenchmarkTransaction{}, fmt.Errorf("wc transaction requires name and value")
		}
		value, err := strconv.ParseInt(strings.TrimSpace(record[2]), 10, 64)
		if err != nil {
			return BenchmarkTransaction{}, fmt.Errorf("invalid value in wc transaction: %v", err)
		}
		return BenchmarkTransaction{
			txType: "wc",
			name1:  strings.TrimSpace(record[1]),
			value:  value,
		}, nil
	default:
		return BenchmarkTransaction{}, fmt.Errorf("unknown transaction type: %s", txType)
	}
}

// Convert benchmark transaction to proto.Transaction format
func convertToProtoTransaction(tx BenchmarkTransaction, clientId string) (*proto.Transaction, bool) {
	// bool indicates if it's a read-only operation
	switch tx.txType {
	case "bal":
		// Balance query: (name) -> READ_ONLY
		return &proto.Transaction{
			FromClientId: tx.name1,
			ToClientId:   "READ_ONLY",
			Amount:       0,
		}, true
	case "dc":
		// Deposit credit: SYSTEM -> name, value
		return &proto.Transaction{
			FromClientId: "SYSTEM",
			ToClientId:   tx.name1,
			Amount:       tx.value,
		}, false
	case "ts":
		// Transfer send: name -> SYSTEM, value (or SYSTEM -> name if negative)
		if tx.value < 0 {
			// Negative value means deposit to account
			return &proto.Transaction{
				FromClientId: "SYSTEM",
				ToClientId:   tx.name1,
				Amount:       -tx.value,
			}, false
		}
		return &proto.Transaction{
			FromClientId: tx.name1,
			ToClientId:   "SYSTEM",
			Amount:       tx.value,
		}, false
	case "amg":
		// Amalgamate: name1 -> name2, transfer all funds (use -1 as marker)
		return &proto.Transaction{
			FromClientId: tx.name1,
			ToClientId:   tx.name2,
			Amount:       -1, // Special marker for AMALGAMATE
		}, false
	case "wc":
		// Write check: name -> SYSTEM, value (withdrawal)
		return &proto.Transaction{
			FromClientId: tx.name1,
			ToClientId:   "SYSTEM",
			Amount:       tx.value,
		}, false
	default:
		return nil, false
	}
}

// SubmitTransaction submits a transaction to PBFT
func SubmitTransaction(
	ctx context.Context,
	clientListener *ClientServer,
	client *ClientInstance,
	pbftClient proto.PbftClient,
	tx *proto.Transaction,
	timestamp int64,
	f int,
	read bool,
	replyChan chan *proto.Reply,
	replies map[int64]map[string]bool,
	replyMessages map[int64]map[string]map[string]int,
	replyMu *sync.RWMutex,
) error {
	request := &proto.Request{
		Transaction: tx,
		Timestamp:   timestamp,
		ClientId:    client.Id,
	}

	sig, err := utils.SignRequest(request, client.PrivateKey)
	if err != nil {
		return fmt.Errorf("client %s failed sign: %w", client.Id, err)
	}
	request.Signature = sig

	// Send the request
	if !read {
		_, err = pbftClient.ClientRequest(ctx, request)
	} else {
		_, err = pbftClient.ReadClientRequest(ctx, request)
	}
	if err != nil {
		return fmt.Errorf("client %s, failed to submit transaction: %w", client.Id, err)
	}

	// Wait for replies and update the global maps
	neededReplies := 2*f + 1
	timeoutCtx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()

	for {
		// Check if we have enough replies using the global maps
		replyMu.RLock()
		tsReplies := replies[timestamp]
		tsReplyMessages := replyMessages[timestamp]
		replyMu.RUnlock()

		if tsReplies != nil && len(tsReplies) >= neededReplies {
			// Check quorum for read requests
			if read {
				foundQuorum := false
				for _, replicaMap := range tsReplyMessages {
					// Count unique replicas for this message
					uniqueReplicas := len(replicaMap)
					if uniqueReplicas >= neededReplies {
						foundQuorum = true
						break
					}
				}
				if !foundQuorum {
					// Continue waiting for more replies
				} else {
					return nil
				}
			} else {
				// For write requests, we just need 2f+1 replies
				return nil
			}
		}

		select {
		case r := <-replyChan:
			if !r.Result {
				continue
			}
			// Update the global maps
			replyMu.Lock()
			if replies[timestamp] == nil {
				replies[timestamp] = make(map[string]bool)
			}
			if replyMessages[timestamp] == nil {
				replyMessages[timestamp] = make(map[string]map[string]int)
			}
			if replyMessages[timestamp][r.Message] == nil {
				replyMessages[timestamp][r.Message] = make(map[string]int)
			}
			replies[timestamp][r.ReplicaId] = r.Result
			replyMessages[timestamp][r.Message][r.ReplicaId]++
			replyMu.Unlock()
		case <-timeoutCtx.Done():
			replyMu.RLock()
			gotReplies := 0
			if tsReplies != nil {
				gotReplies = len(tsReplies)
			}
			replyMu.RUnlock()
			return fmt.Errorf("client %s timeout waiting for %d replies (got %d)", client.Id, neededReplies, gotReplies)
		}
	}
}

// SubmitReadOnlyToAllReplicas sends read-only request to all replicas
func SubmitReadOnlyToAllReplicas(
	clientListener *ClientServer,
	client *ClientInstance,
	nodes []string,
	accountName string,
	timestamp int64,
	f int,
) error {
	tx := &proto.Transaction{FromClientId: accountName, ToClientId: "READ_ONLY", Amount: 0}
	request := &proto.Request{
		Transaction: tx,
		Timestamp:   timestamp,
		ClientId:    client.Id,
	}

	sig, err := utils.SignRequest(request, client.PrivateKey)
	if err != nil {
		return fmt.Errorf("client %s failed to sign: %w", client.Id, err)
	}
	request.Signature = sig

	replyChan := make(chan *proto.Reply, (3*f)+1)
	client.Mu.Lock()
	client.PendingRequests[timestamp] = replyChan
	client.Mu.Unlock()

	defer func() {
		client.Mu.Lock()
		delete(client.PendingRequests, timestamp)
		client.Mu.Unlock()
	}()

	// Send ReadClientRequest to ALL replicas in parallel
	var sendWg sync.WaitGroup
	for _, nodeAddr := range nodes {
		sendWg.Go(func() {
			conn, err := utils.Connect(nodeAddr)
			if err != nil {
				return
			}
			defer conn.Close()

			pbftClient := proto.NewPbftClient(conn)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
			defer cancel()
			_, _ = pbftClient.ReadClientRequest(ctx, request)
		})
	}
	sendWg.Wait()

	replies := make(map[string]bool)
	replyMessages := make(map[string]int)
	neededReplies := 2*f + 1

	timeoutCtx, cancel := context.WithTimeout(context.Background(), client.Timeout*10)
	defer cancel()

	for len(replies) < neededReplies {
		select {
		case r := <-replyChan:
			if !r.Result {
				continue
			}
			replies[r.ReplicaId] = r.Result
			replyMessages[r.Message]++
		case <-timeoutCtx.Done():
			return fmt.Errorf("client %s timeout waiting for %d replies (got %d)", client.Id, neededReplies, len(replies))
		}
	}

	// Check if at least 2f+1 reply messages are the same
	foundQuorum := false
	for _, count := range replyMessages {
		if count >= neededReplies {
			foundQuorum = true
			break
		}
	}

	if !foundQuorum {
		return fmt.Errorf("client %s could not get a quorum of matching replies (ts: %d)", client.Id, timestamp)
	}

	return nil
}

// ClientReply handles incoming replies from replicas
func (c *ClientServer) ClientReply(ctx context.Context, reply *proto.Reply) (*emptypb.Empty, error) {
	c.Mu.RLock()
	client, clientExists := c.Clients[reply.ClientId]
	c.Mu.RUnlock()

	if !clientExists {
		return &emptypb.Empty{}, nil
	}

	replicaPublicKey, ok := c.nodeKeys[reply.ReplicaId]
	if !ok {
		return &emptypb.Empty{}, nil
	}

	if !utils.VerifyReply(reply, replicaPublicKey) {
		return &emptypb.Empty{}, nil
	}

	// Extract and cache view from reply
	if reply.View >= 0 {
		client.Mu.Lock()
		if client.CurrentView < reply.View {
			client.CurrentView = reply.View
		}
		client.Mu.Unlock()
	}

	c.Mu.RLock()
	replyChan, ok := client.PendingRequests[reply.Timestamp]
	c.Mu.RUnlock()

	if ok {
		select {
		case replyChan <- reply:
		default:
		}
	}

	return &emptypb.Empty{}, nil
}

func startServer(clientListener *ClientServer) {
	lis, err := net.Listen("tcp", clientListener.ListenAddr)
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}
	s := grpc.NewServer()
	proto.RegisterClientListenerServer(s, clientListener)
	log.Printf("Benchmark client server listening at %v", lis.Addr())
	if err := s.Serve(lis); err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
}

// RegisterClientKeysWithServers registers all client public keys with all servers
func RegisterClientKeysWithServers(clientServer *ClientServer, nodes []string, allClientIDs []string) error {
	log.Printf("Registering client keys with %d servers...", len(nodes))

	// Prepare client keys
	clientKeys := make([]*proto.ClientPublicKey, 0, len(allClientIDs))

	for _, clientId := range allClientIDs {
		clientServer.Mu.RLock()
		client, ok := clientServer.Clients[clientId]
		clientServer.Mu.RUnlock()

		if !ok {
			log.Printf("Warning: Client %s not found in client server", clientId)
			continue
		}

		// Serialize public key to PEM
		publicKeyPEM, err := utils.MarshalPublicKey(&client.PrivateKey.PublicKey)
		if err != nil {
			log.Printf("Failed to marshal public key for client %s: %v", clientId, err)
			continue
		}

		clientKeys = append(clientKeys, &proto.ClientPublicKey{
			ClientId:     clientId,
			PublicKeyPem: publicKeyPEM,
		})
	}

	log.Printf("Prepared %d client keys for registration", len(clientKeys))

	// Register with all servers
	request := &proto.RegisterClientKeysRequest{
		ClientKeys: clientKeys,
	}

	var wg sync.WaitGroup
	successCount := 0
	var mu sync.Mutex

	for _, node := range nodes {
		wg.Add(1)
		go func(nodeAddr string) {
			defer wg.Done()

			conn, err := utils.Connect(nodeAddr)
			if err != nil {
				log.Printf("Failed to connect to %s for key registration: %v", nodeAddr, err)
				return
			}
			defer conn.Close()

			pbftClient := proto.NewPbftClient(conn)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // Longer timeout for bulk registration
			defer cancel()

			_, err = pbftClient.RegisterClientKeys(ctx, request)
			if err != nil {
				log.Printf("Failed to register client keys with %s: %v", nodeAddr, err)
				return
			}

			mu.Lock()
			successCount++
			mu.Unlock()

			log.Printf("Successfully registered client keys with %s", nodeAddr)
		}(node)
	}

	wg.Wait()

	log.Printf("Registered client keys with %d/%d servers", successCount, len(nodes))

	if successCount == 0 {
		return fmt.Errorf("failed to register client keys with any server")
	}

	return nil
}

// Process transactions from CSV file
func processTransactions(csvPath string, clientServer *ClientServer, nodes []string) {
	file, err := os.Open(csvPath)
	if err != nil {
		log.Fatalf("Failed to open CSV file: %v", err)
	}
	defer file.Close()

	reader := csv.NewReader(file)
	records, err := reader.ReadAll()
	if err != nil {
		log.Fatalf("Failed to read CSV file: %v", err)
	}

	numNodes := len(nodes)
	f := (numNodes - 1) / 3

	// Global reply channel and maps per timestamp
	replyChannels := make(map[int64]chan *proto.Reply)
	replies := make(map[int64]map[string]bool)
	replyMessages := make(map[int64]map[string]map[string]int)
	var replyMu sync.RWMutex

	// Metrics tracking
	var metricsMu sync.Mutex
	var latencies []time.Duration
	var totalTransactions int64
	var successfulTransactions int64
	var failedTransactions int64
	startTime := time.Now()

	var wg sync.WaitGroup

	// Group transactions by client (account name)
	clientTxs := make(map[string][]BenchmarkTransaction)
	for _, record := range records {
		if len(record) == 0 || record[0] == "" {
			continue
		}
		tx, err := parseBenchmarkTransaction(record)
		if err != nil {
			log.Printf("Failed to parse transaction: %v, error: %v", record, err)
			continue
		}
		// Use the account name as the client ID
		clientId := tx.name1
		clientTxs[clientId] = append(clientTxs[clientId], tx)
	}

	for clientId, txs := range clientTxs {
		clientServer.Mu.RLock()
		client, ok := clientServer.Clients[clientId]
		clientServer.Mu.RUnlock()

		if !ok {
			log.Printf("Warning: No client instance found for ID %s. Skipping.", clientId)
			continue
		}

		wg.Go(func() {
			for _, tx := range txs {
				txStartTime := time.Now()
				timestamp := getUniqueTimestamp()
				protoTx, isRead := convertToProtoTransaction(tx, clientId)

				// Create global reply channel and maps for this timestamp
				replyMu.Lock()
				replyChan, exists := replyChannels[timestamp]
				if !exists {
					replyChan = make(chan *proto.Reply, (3*f)+1)
					replyChannels[timestamp] = replyChan
					replies[timestamp] = make(map[string]bool)
					replyMessages[timestamp] = make(map[string]map[string]int)
				}
				replyMu.Unlock()

				// Store channel in client's PendingRequests
				client.Mu.Lock()
				client.PendingRequests[timestamp] = replyChan
				client.Mu.Unlock()

				var txErr error
				var txSuccess bool

				// Clean up after transaction completes
				defer func() {
					txEndTime := time.Now()
					latency := txEndTime.Sub(txStartTime)

					// Update metrics
					metricsMu.Lock()
					totalTransactions++
					if txErr == nil && txSuccess {
						successfulTransactions++
						latencies = append(latencies, latency)
					} else {
						failedTransactions++
					}
					metricsMu.Unlock()

					replyMu.Lock()
					delete(replyChannels, timestamp)
					delete(replies, timestamp)
					delete(replyMessages, timestamp)
					close(replyChan)
					replyMu.Unlock()

					client.Mu.Lock()
					delete(client.PendingRequests, timestamp)
					client.Mu.Unlock()
				}()

				if isRead {
					// Read-only request
					txErr = SubmitReadOnlyToAllReplicas(clientServer, client, nodes, tx.name1, timestamp, f)
					if txErr == nil {
						txSuccess = true
					} else {
						log.Printf("Read-only request failed for client %s: %v", clientId, txErr)
					}
				} else {
					// Write request: try primary first, then broadcast
					success := false
					for !success {
						client.Mu.RLock()
						cachedView := client.CurrentView
						client.Mu.RUnlock()

						primaryIndex := int(cachedView) % len(nodes)
						primaryAddr := nodes[primaryIndex]

						conn, err := utils.Connect(primaryAddr)
						if err == nil {
							pbftClient := proto.NewPbftClient(conn)
							ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
							err = SubmitTransaction(ctx, clientServer, client, pbftClient, protoTx, timestamp, f, false, replyChan, replies, replyMessages, &replyMu)
							conn.Close()
							cancel()
							if err == nil {
								success = true
								txSuccess = true
							} else {
								// Primary failed, broadcast to all
								for _, nodeAddr := range nodes {
									conn, err := utils.Connect(nodeAddr)
									if err != nil {
										continue
									}
									pbftClient := proto.NewPbftClient(conn)
									ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
									err = SubmitTransaction(ctx, clientServer, client, pbftClient, protoTx, timestamp, f, false, replyChan, replies, replyMessages, &replyMu)
									conn.Close()
									cancel()
									if err == nil {
										success = true
										txSuccess = true
										break
									}
								}
								if !success {
									txErr = fmt.Errorf("failed to submit transaction to any node")
								}
							}
						} else {
							// Couldn't connect to primary, broadcast to all
							for _, nodeAddr := range nodes {
								conn, err := utils.Connect(nodeAddr)
								if err != nil {
									continue
								}
								pbftClient := proto.NewPbftClient(conn)
								ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
								err = SubmitTransaction(ctx, clientServer, client, pbftClient, protoTx, timestamp, f, false, replyChan, replies, replyMessages, &replyMu)
								conn.Close()
								cancel()
								if err == nil {
									success = true
									txSuccess = true
									break
								}
							}
							if !success {
								txErr = fmt.Errorf("failed to connect to any node")
							}
						}
					}
				}
			}
		})
	}
	wg.Wait()

	// Calculate and display metrics
	endTime := time.Now()
	totalDuration := endTime.Sub(startTime)

	metricsMu.Lock()
	defer metricsMu.Unlock()

	// Calculate average latency
	var avgLatency time.Duration
	if len(latencies) > 0 {
		var totalLatency time.Duration
		for _, lat := range latencies {
			totalLatency += lat
		}
		avgLatency = totalLatency / time.Duration(len(latencies))
	}

	// Calculate throughput (transactions per second)
	var throughput float64
	if totalDuration.Seconds() > 0 {
		throughput = float64(successfulTransactions) / totalDuration.Seconds()
	}

	// Display metrics
	fmt.Println("\n" + strings.Repeat("=", 80))
	fmt.Println("BENCHMARK RESULTS")
	fmt.Println(strings.Repeat("=", 80))
	if len(latencies) > 0 {
		fmt.Printf("Average Latency:        %v\n", avgLatency)
	} else {
		fmt.Printf("Average Latency:        N/A (no successful transactions)\n")
	}
	fmt.Printf("Average Throughput:     %.2f transactions/second\n", throughput)
	fmt.Println(strings.Repeat("=", 80))
}

func main() {
	csvPath := flag.String("csv", "data/load.csv", "Path to the CSV file containing transactions")
	clientPort := flag.Int("port", 50058, "Base port for client listener")
	flag.Parse()

	atomic.StoreInt64(&timestampCounter, time.Now().UnixNano())

	// Generate client IDs: C1 to C10000
	numClients := 10000
	allClientIDs := make([]string, numClients)
	for i := 1; i <= numClients; i++ {
		allClientIDs[i-1] = fmt.Sprintf("C%d", i)
	}

	nodes := []string{"localhost:50051", "localhost:50052", "localhost:50053", "localhost:50054", "localhost:50055", "localhost:50056", "localhost:50057"}

	// Load or generate client keys
	clientKeys := make(map[string]*rsa.PrivateKey)
	replicaKeys := make(map[string]*rsa.PublicKey)

	log.Printf("Loading keys for %d clients...", numClients)
	for _, id := range allClientIDs {
		path := fmt.Sprintf("keys/%s.private", id)
		privKey, err := utils.LoadPrivateKey(path)
		if err != nil {
			log.Fatalf("Failed to load private key %s: %v. Please generate keys first using generate_keys.sh", id, err)
		}
		clientKeys[id] = privKey
		if (len(clientKeys) % 1000) == 0 {
			log.Printf("Loaded keys for %d clients...", len(clientKeys))
		}
	}
	log.Printf("Loaded private keys for all %d clients", numClients)

	// Load replica public keys
	for _, node := range nodes {
		path := fmt.Sprintf("keys/%s.pub", node)
		pubKey, err := utils.LoadPublicKey(path)
		if err != nil {
			log.Fatalf("Failed to load public key %s: %v", node, err)
		}
		replicaKeys[node] = pubKey
	}
	log.Printf("Loaded public keys for all replicas")

	clientListenAddr := fmt.Sprintf("localhost:%d", *clientPort)
	clientServer := &ClientServer{
		Clients:    make(map[string]*ClientInstance),
		ListenAddr: clientListenAddr,
		nodeKeys:   replicaKeys,
	}

	// Create client instances
	for _, id := range allClientIDs {
		clientServer.Clients[id] = &ClientInstance{
			Id:              id,
			Timeout:         2 * time.Second,
			PrivateKey:      clientKeys[id],
			PendingRequests: make(map[int64]chan *proto.Reply),
			CurrentView:     0,
		}
	}
	log.Printf("Created %d client instances", numClients)

	// Start client server
	go startServer(clientServer)

	// Wait a bit for server to start
	time.Sleep(1 * time.Second)

	// Register client keys with all servers
	if err := RegisterClientKeysWithServers(clientServer, nodes, allClientIDs); err != nil {
		log.Printf("Warning: Failed to register some client keys: %v", err)
		// Continue anyway - servers might load keys from files
	} else {
		log.Printf("Successfully registered all client keys with servers")
	}

	// Process transactions
	processTransactions(*csvPath, clientServer, nodes)
}
