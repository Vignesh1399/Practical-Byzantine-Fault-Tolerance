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

// Global server connections
var (
	globalConnections map[string]*grpc.ClientConn
	globalClients     map[string]proto.PbftClient
	connectionsMu     sync.RWMutex
)

func getUniqueTimestamp() int64 {
	return atomic.AddInt64(&timestampCounter, 1)
}

// InitializeGlobalConnections creates and stores connections to all nodes
func InitializeGlobalConnections(nodes []string) error {
	connectionsMu.Lock()
	defer connectionsMu.Unlock()

	globalConnections = make(map[string]*grpc.ClientConn)
	globalClients = make(map[string]proto.PbftClient)

	log.Printf("Initializing %d global server connections...", len(nodes))
	for _, nodeAddr := range nodes {
		conn, err := utils.Connect(nodeAddr)
		if err != nil {
			log.Printf("Failed to connect to %s: %v", nodeAddr, err)
			// Continue with other nodes, but log the error
			continue
		}
		globalConnections[nodeAddr] = conn
		globalClients[nodeAddr] = proto.NewPbftClient(conn)
		log.Printf("Connected to %s", nodeAddr)
	}

	if len(globalConnections) == 0 {
		return fmt.Errorf("failed to establish any connections")
	}

	log.Printf("Successfully initialized %d/%d connections", len(globalConnections), len(nodes))
	return nil
}

// GetGlobalClient returns the global client for a node address
func GetGlobalClient(nodeAddr string) (proto.PbftClient, error) {
	connectionsMu.RLock()
	defer connectionsMu.RUnlock()

	if globalClients == nil {
		return nil, fmt.Errorf("global connections not initialized")
	}

	client, ok := globalClients[nodeAddr]
	if !ok {
		return nil, fmt.Errorf("no connection found for %s", nodeAddr)
	}
	return client, nil
}

// CloseGlobalConnections closes all global connections
func CloseGlobalConnections() {
	connectionsMu.Lock()
	defer connectionsMu.Unlock()

	if globalConnections == nil {
		return
	}

	log.Printf("Closing %d global connections...", len(globalConnections))
	for nodeAddr, conn := range globalConnections {
		if conn != nil {
			conn.Close()
			log.Printf("Closed connection to %s", nodeAddr)
		}
	}
	globalConnections = nil
	globalClients = nil
}

// BenchmarkTransaction represents a parsed transaction from the benchmark CSV
type BenchmarkTransaction struct {
	txType string // bal, dc, ts, amg, wc
	name1  string
	name2  string
	value  int64
}

// Parse benchmark transaction from CSV format: type,name,value,timestamp
func parseBenchmarkTransaction(record []string) (BenchmarkTransaction, error) {
	if len(record) == 0 || record[0] == "" {
		return BenchmarkTransaction{}, fmt.Errorf("empty transaction record")
	}

	// Skip header row
	if strings.ToLower(record[0]) == "type" {
		return BenchmarkTransaction{}, fmt.Errorf("header row, skip")
	}

	txType := strings.TrimSpace(record[0])

	// CSV format: type,name,value,timestamp
	// We need at least type and name
	if len(record) < 2 {
		return BenchmarkTransaction{}, fmt.Errorf("transaction record requires at least type and name")
	}

	name := strings.TrimSpace(record[1])

	switch txType {
	case "bal":
		// bal: type,name,value,timestamp (value is 0, can be ignored)
		return BenchmarkTransaction{
			txType: "bal",
			name1:  name,
			value:  0,
		}, nil
	case "dc":
		// dc: type,name,value,timestamp
		if len(record) < 3 {
			return BenchmarkTransaction{}, fmt.Errorf("dc transaction requires value")
		}
		value, err := strconv.ParseInt(strings.TrimSpace(record[2]), 10, 64)
		if err != nil {
			return BenchmarkTransaction{}, fmt.Errorf("invalid value in dc transaction: %v", err)
		}
		return BenchmarkTransaction{
			txType: "dc",
			name1:  name,
			value:  value,
		}, nil
	case "ts":
		// ts: type,name,value,timestamp
		if len(record) < 3 {
			return BenchmarkTransaction{}, fmt.Errorf("ts transaction requires value")
		}
		value, err := strconv.ParseInt(strings.TrimSpace(record[2]), 10, 64)
		if err != nil {
			return BenchmarkTransaction{}, fmt.Errorf("invalid value in ts transaction: %v", err)
		}
		return BenchmarkTransaction{
			txType: "ts",
			name1:  name,
			value:  value,
		}, nil
	case "amg":
		// amg: type,name1,name2,timestamp
		// In CSV format: amg,C4,C72,0
		// record[1] = name1 (C4), record[2] = name2 (C72)
		if len(record) < 3 {
			return BenchmarkTransaction{}, fmt.Errorf("amg transaction requires two names")
		}
		name2 := strings.TrimSpace(record[2])
		// Check if name2 is actually a number (should be a client ID like C72)
		// If it's a number, it's an error - amg should have two client IDs
		if _, err := strconv.ParseInt(name2, 10, 64); err == nil {
			return BenchmarkTransaction{}, fmt.Errorf("amg transaction second field should be a client ID, not a number: %s", name2)
		}
		return BenchmarkTransaction{
			txType: "amg",
			name1:  name,
			name2:  name2,
			value:  0,
		}, nil
	case "wc":
		// wc: type,name,value,timestamp
		if len(record) < 3 {
			return BenchmarkTransaction{}, fmt.Errorf("wc transaction requires value")
		}
		value, err := strconv.ParseInt(strings.TrimSpace(record[2]), 10, 64)
		if err != nil {
			return BenchmarkTransaction{}, fmt.Errorf("invalid value in wc transaction: %v", err)
		}
		return BenchmarkTransaction{
			txType: "wc",
			name1:  name,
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

	// Send ReadClientRequest to ALL replicas in parallel using global connections
	var sendWg sync.WaitGroup
	for _, nodeAddr := range nodes {
		sendWg.Add(1)
		go func(addr string) {
			defer sendWg.Done()
			pbftClient, err := GetGlobalClient(addr)
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
			defer cancel()
			_, _ = pbftClient.ReadClientRequest(ctx, request)
		}(nodeAddr)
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

			pbftClient, err := GetGlobalClient(nodeAddr)
			if err != nil {
				log.Printf("Failed to get global client for %s: %v", nodeAddr, err)
				return
			}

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
func processTransactions(csvPath string, clientServer *ClientServer, nodes []string, testDuration time.Duration) {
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
	var completedRequests int64 // Requests that completed within the test duration
	startTime := time.Now()

	// Create context with timeout for test duration
	testCtx, testCancel := context.WithTimeout(context.Background(), testDuration)
	defer testCancel()

	var wg sync.WaitGroup

	// Parse all transactions from CSV
	allTxs := make([]BenchmarkTransaction, 0)
	for i, record := range records {
		// Skip header row (first row)
		if i == 0 {
			continue
		}
		if len(record) == 0 || record[0] == "" {
			continue
		}
		tx, err := parseBenchmarkTransaction(record)
		if err != nil {
			// Skip header row errors silently
			if strings.Contains(err.Error(), "header row") {
				continue
			}
			log.Printf("Failed to parse transaction: %v, error: %v", record, err)
			continue
		}
		allTxs = append(allTxs, tx)
	}

	if len(allTxs) == 0 {
		log.Fatalf("No valid transactions found in CSV file")
	}

	log.Printf("Starting benchmark test for %v...", testDuration)
	log.Printf("Loaded %d transaction templates from CSV", len(allTxs))

	// Group transactions by client ID (like in client/main.go)
	clientTxs := make(map[string][]BenchmarkTransaction)
	for _, tx := range allTxs {
		// Use tx.name1 as the client ID for the transaction
		txClientId := tx.name1
		if txClientId == "" || txClientId == "SYSTEM" {
			// Skip transactions without a valid client ID
			continue
		}
		clientTxs[txClientId] = append(clientTxs[txClientId], tx)
	}

	log.Printf("Grouped transactions: %d clients have transactions", len(clientTxs))

	// Start a goroutine for each client to continuously submit transactions
	// Each client only processes transactions that belong to it
	for _, clientId := range []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"} {
		clientServer.Mu.RLock()
		client, ok := clientServer.Clients[clientId]
		clientServer.Mu.RUnlock()

		if !ok {
			continue
		}

		// Get transactions for this client
		clientTransactions, hasTxs := clientTxs[clientId]
		if !hasTxs || len(clientTransactions) == 0 {
			// This client has no transactions, skip it
			continue
		}

		wg.Add(1)
		go func(cid string, cl *ClientInstance, txs []BenchmarkTransaction) {
			defer wg.Done()
			txIndex := 0
			for {
				// Check if test duration has expired
				select {
				case <-testCtx.Done():
					return
				default:
				}

				// Cycle through this client's transactions only
				tx := txs[txIndex%len(txs)]
				txIndex++

				// Use this client for the transaction
				txClientId := cid
				txClient := cl

				txStartTime := time.Now()
				timestamp := getUniqueTimestamp()
				protoTx, isRead := convertToProtoTransaction(tx, txClientId)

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
				txClient.Mu.Lock()
				txClient.PendingRequests[timestamp] = replyChan
				txClient.Mu.Unlock()

				var txErr error
				var txSuccess bool
				var txCompleted bool

				// Submit transaction and wait for it to complete (closed-loop client)
				// Each client waits for the response to its previous request before sending the next one
				if isRead {
					// Read-only request
					txErr = SubmitReadOnlyToAllReplicas(clientServer, txClient, nodes, tx.name1, timestamp, f)
					if txErr == nil {
						txSuccess = true
					}
				} else {
					// Write request: try primary first, then broadcast
					success := false
					for !success {
						// Check if test duration expired
						select {
						case <-testCtx.Done():
							// Clean up and return
							replyMu.Lock()
							delete(replyChannels, timestamp)
							delete(replies, timestamp)
							delete(replyMessages, timestamp)
							close(replyChan)
							replyMu.Unlock()
							txClient.Mu.Lock()
							delete(txClient.PendingRequests, timestamp)
							txClient.Mu.Unlock()
							return
						default:
						}

						txClient.Mu.RLock()
						cachedView := txClient.CurrentView
						txClient.Mu.RUnlock()

						primaryIndex := int(cachedView) % len(nodes)
						primaryAddr := nodes[primaryIndex]

						pbftClient, err := GetGlobalClient(primaryAddr)
						if err == nil {
							ctx, cancel := context.WithTimeout(context.Background(), txClient.Timeout)
							err = SubmitTransaction(ctx, clientServer, txClient, pbftClient, protoTx, timestamp, f, false, replyChan, replies, replyMessages, &replyMu)
							cancel()
							if err == nil {
								success = true
								txSuccess = true
							} else {
								// Primary failed, broadcast to all
								for _, nodeAddr := range nodes {
									select {
									case <-testCtx.Done():
										// Clean up and return
										replyMu.Lock()
										delete(replyChannels, timestamp)
										delete(replies, timestamp)
										delete(replyMessages, timestamp)
										close(replyChan)
										replyMu.Unlock()
										txClient.Mu.Lock()
										delete(txClient.PendingRequests, timestamp)
										txClient.Mu.Unlock()
										return
									default:
									}
									pbftClient, err := GetGlobalClient(nodeAddr)
									if err != nil {
										continue
									}
									ctx, cancel := context.WithTimeout(context.Background(), txClient.Timeout)
									err = SubmitTransaction(ctx, clientServer, txClient, pbftClient, protoTx, timestamp, f, false, replyChan, replies, replyMessages, &replyMu)
									cancel()
									if err == nil {
										success = true
										txSuccess = true
										break
									}
								}
								if !success {
									txErr = fmt.Errorf("failed to submit transaction to any node")
									break
								}
							}
						} else {
							// Couldn't get primary connection, broadcast to all
							for _, nodeAddr := range nodes {
								select {
								case <-testCtx.Done():
									// Clean up and return
									replyMu.Lock()
									delete(replyChannels, timestamp)
									delete(replies, timestamp)
									delete(replyMessages, timestamp)
									close(replyChan)
									replyMu.Unlock()
									txClient.Mu.Lock()
									delete(txClient.PendingRequests, timestamp)
									txClient.Mu.Unlock()
									return
								default:
								}
								pbftClient, err := GetGlobalClient(nodeAddr)
								if err != nil {
									continue
								}
								ctx, cancel := context.WithTimeout(context.Background(), txClient.Timeout)
								err = SubmitTransaction(ctx, clientServer, txClient, pbftClient, protoTx, timestamp, f, false, replyChan, replies, replyMessages, &replyMu)
								cancel()
								if err == nil {
									success = true
									txSuccess = true
									break
								}
							}
							if !success {
								txErr = fmt.Errorf("failed to connect to any node")
								break
							}
						}
					}
				}

				// Check if transaction completed within test duration
				txEndTime := time.Now()
				if txEndTime.Before(startTime.Add(testDuration)) {
					txCompleted = true
				}

				latency := txEndTime.Sub(txStartTime)

				// Update metrics
				metricsMu.Lock()
				totalTransactions++
				if txErr == nil && txSuccess {
					if txCompleted {
						completedRequests++
						latencies = append(latencies, latency)
					}
					successfulTransactions++
				} else {
					failedTransactions++
				}
				metricsMu.Unlock()

				// Clean up after transaction completes
				replyMu.Lock()
				delete(replyChannels, timestamp)
				delete(replies, timestamp)
				delete(replyMessages, timestamp)
				close(replyChan)
				replyMu.Unlock()

				txClient.Mu.Lock()
				delete(txClient.PendingRequests, timestamp)
				txClient.Mu.Unlock()

				// Transaction completed - continue to next transaction (closed-loop)
			}
		}(clientId, client, clientTransactions)
	}

	// Wait for test duration to expire
	<-testCtx.Done()
	endTime := time.Now()
	totalDuration := endTime.Sub(startTime)
	log.Printf("Test duration expired. Waiting for in-flight transactions to complete...")

	// Give some time for in-flight transactions to complete
	time.Sleep(5 * time.Second)

	// Wait for all goroutines to finish
	wg.Wait()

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
		throughput = float64(completedRequests) / totalDuration.Seconds()
	}

	// Display metrics
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("BENCHMARK RESULTS")
	fmt.Println(strings.Repeat("=", 60))
	fmt.Printf("Test Duration:          %v\n", testDuration)
	fmt.Printf("Completed Requests:     %d\n", completedRequests)
	fmt.Printf("Total Submitted:        %d\n", totalTransactions)
	if len(latencies) > 0 {
		fmt.Printf("Average Latency:        %v\n", avgLatency)
	} else {
		fmt.Printf("Average Latency:        N/A (no successful transactions)\n")
	}
	fmt.Printf("Throughput:             %.2f requests/second\n", throughput)
	fmt.Println(strings.Repeat("=", 60))
}

func main() {
	csvPath := flag.String("csv", "data/load.csv", "Path to the CSV file containing transactions")
	clientPort := flag.Int("port", 50058, "Base port for client listener")
	durationSeconds := flag.Int("duration", 60, "Test duration in seconds")
	flag.Parse()

	testDuration := time.Duration(*durationSeconds) * time.Second
	log.Printf("Test duration set to: %v", testDuration)

	atomic.StoreInt64(&timestampCounter, time.Now().UnixNano())

	// Generate client IDs: A to J
	numClients := 10
	allClientIDs := make([]string, numClients)
	for i := 1; i <= numClients; i++ {
		allClientIDs[i-1] = string(rune('A' + i - 1))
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
		if (len(clientKeys) % 10) == 0 {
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

	// Initialize global connections to all nodes
	if err := InitializeGlobalConnections(nodes); err != nil {
		log.Fatalf("Failed to initialize global connections: %v", err)
	}
	defer CloseGlobalConnections()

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
	processTransactions(*csvPath, clientServer, nodes, testDuration)

	// printdb
	utils.CallPrintDB(nodes)
}
