package main

import (
	"bufio"
	"context"
	"crypto/rsa"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"os"
	"pbft/proto"
	"pbft/utils"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type TransactionInfo struct {
	fromId string
	toId   string
	amount int64
}

var timestampCounter int64

func getUniqueTimestamp() int64 {
	return atomic.AddInt64(&timestampCounter, 1)
}

type TransactionSet struct {
	id           string
	transactions []TransactionInfo
	nodes        map[int]bool
}

func readCSV(file *os.File) ([][]string, error) {
	reader := csv.NewReader(file)
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	return records, nil
}

func parseTransactionString(txString string) (TransactionInfo, error) {
	transactions := TransactionInfo{}

	if strings.Contains(txString, "LF") {
		return TransactionInfo{
			fromId: "LF",
			toId:   "LF",
			amount: 0,
		}, nil
	}
	reRead := regexp.MustCompile(`^\s*\(([^,)]+)\)\s*$`)
	readMatches := reRead.FindStringSubmatch(txString)
	if len(readMatches) == 2 {
		log.Printf("Parsed read-only request for: %s", readMatches[1])
		return TransactionInfo{
			fromId: strings.TrimSpace(readMatches[1]),
			toId:   "READ_ONLY",
			amount: 0,
		}, nil
	}
	re := regexp.MustCompile(`\(([^,]+),([^,]+),([^)]+)\)`)
	matches := re.FindStringSubmatch(txString)
	if len(matches) != 4 {
		return TransactionInfo{}, fmt.Errorf("invalid transaction string: %s", txString)
	}
	transactions.fromId = strings.TrimSpace(matches[1])
	transactions.toId = strings.TrimSpace(matches[2])
	amountStr := strings.TrimSpace(matches[3])

	amount, err := strconv.Atoi(amountStr)
	if err != nil {
		return TransactionInfo{}, fmt.Errorf("invalid amount in transaction string: %s", txString)
	}
	transactions.amount = int64(amount)
	return transactions, nil
}

func parseNodesString(nodesString string) map[int]bool {
	nodes := make(map[int]bool)
	for i := 1; i < 8; i++ {
		nodename := fmt.Sprintf("n%d", i)
		if strings.Contains(nodesString, nodename) {
			nodes[i] = true
		} else {
			nodes[i] = false
		}
	}
	return nodes
}

func preProcess(records [][]string) ([]TransactionSet, error) {
	transactionSets := []TransactionSet{}
	currentSet := "0"

	for i, record := range records {
		if i == 0 {
			continue
		}

		if len(record) < 3 {
			log.Println("Skipping malformed row ", i+1, "record", record)
			continue
		}

		setIdstring := strings.TrimSpace(record[0])
		txString := strings.TrimSpace(record[1])
		nodesString := strings.TrimSpace(record[2])

		if setIdstring != currentSet && setIdstring != "" {
			transactionSets = append(transactionSets, TransactionSet{})
			transactionSets[len(transactionSets)-1].id = setIdstring
			transactionSets[len(transactionSets)-1].nodes = parseNodesString(nodesString)
			currentSet = setIdstring
		}

		tx, err := parseTransactionString(txString)
		if err != nil {
			log.Fatalln("Failed to parse transaction string", "error", err)
			continue
		}

		lastSet := len(transactionSets) - 1
		transactionSets[lastSet].transactions = append(transactionSets[lastSet].transactions, tx)
	}
	//log.Println("Transaction sets", transactionSets)
	return transactionSets, nil
}

func SubmitTransaction(
	ctx context.Context,
	clientListener *ClientServer,
	client *ClientInstance,
	pbftClient proto.PbftClient,
	toId string,
	amount int64,
	timestamp int64,
	f int,
	read bool,
) error {
	//log.Printf("Client '%s' is submitting transaction: %s -> %s, Amount: %d\n", c.id, c.id, toId, amount)
	tx := &proto.Transaction{FromClientId: client.Id, ToClientId: toId, Amount: amount}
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

	replyChan := make(chan *proto.Reply, (3*f)+1)
	client.Mu.Lock()
	client.PendingRequests[timestamp] = replyChan
	client.Mu.Unlock()

	defer func() {
		client.Mu.Lock()
		delete(client.PendingRequests, timestamp)
		client.Mu.Unlock()
	}()

	if !read {
		_, err = pbftClient.ClientRequest(ctx, request)
	} else {
		_, err = pbftClient.ReadClientRequest(ctx, request)
	}
	if err != nil {
		return fmt.Errorf("client %s, failed to submit transaction: %w", client.Id, err)
	}

	replies := make(map[string]bool)
	replyMessages := make(map[string]int)
	neededReplies := 2*f + 1

	timeoutCtx, cancel := context.WithTimeout(context.Background(), client.Timeout)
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
			return fmt.Errorf("client %s timeout waiting for %d replies(got %d)", client.Id, neededReplies, len(replies))

		}
	}
	// check if atleast 2f+1 reply message are same comparing all messages in reply Messages map
	if read {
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
	}

	// log.Printf("[Client %s] Transaction SUCCESS (ts: %d). Got %d/%d replies.", client.Id, timestamp, len(replies), neededReplies)
	return nil
}

func SubmitReadOnlyToAllReplicas(
	clientListener *ClientServer,
	client *ClientInstance,
	nodes []string,
	fromClientId string,
	timestamp int64,
	f int,
) error {
	tx := &proto.Transaction{FromClientId: fromClientId, ToClientId: "READ_ONLY", Amount: 0}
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
				log.Printf("[Client %s] Failed to connect to %s: %v", client.Id, nodeAddr, err)
				return
			}
			defer conn.Close()

			pbftClient := proto.NewPbftClient(conn)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
			defer cancel()
			_, err = pbftClient.ReadClientRequest(ctx, request)
			if err != nil {
				log.Printf("[Client %s] Failed to send ReadClientRequest to %s: %v", client.Id, nodeAddr, err)
				return
			}
		})
	}
	sendWg.Wait()

	replies := make(map[string]bool)
	replyMessages := make(map[string]int)
	neededReplies := 2*f + 1

	timeoutCtx, cancel := context.WithTimeout(context.Background(), client.Timeout*10) // Longer timeout for parallel sends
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

	//log.Printf("[Client %s] Read-only transaction SUCCESS (ts: %d). Got %d/%d replies.", client.Id, timestamp, len(replies), neededReplies)
	return nil
}

func fireTransactionsInParallel(transactions TransactionSet, clientListener *ClientServer, nodes []string) {
	clientTxsInSet := make(map[string][]TransactionInfo)
	for _, tx := range transactions.transactions {
		clientTxsInSet[tx.fromId] = append(clientTxsInSet[tx.fromId], tx)
	}

	//log.Println("Starting to fire transactions for set", transactions.id)

	numNodes := len(nodes)
	f := (numNodes - 1) / 3

	var wg sync.WaitGroup

	for ClientId, clientTxs := range clientTxsInSet {
		clientListener.Mu.RLock()
		clientInstance, ok := clientListener.Clients[ClientId]
		clientListener.Mu.RUnlock()

		if !ok {
			log.Printf("Warning: No client instance found for ID %s in transaction set %s. Skipping.", ClientId, transactions.id)
			continue
		}
		wg.Go(func() {
			client := clientInstance
			for _, tx := range clientTxs {
				timestamp := getUniqueTimestamp()
				// log.Printf("Client %s is submitting transaction: %s -> %s, Amount: %d, Timestamp: %d\n", client.Id, tx.fromId, tx.toId, tx.amount, timestamp)

				if tx.toId == "READ_ONLY" {
					// For read-only requests, send to ALL replicas in parallel
					err := SubmitReadOnlyToAllReplicas(clientListener, client, nodes, tx.fromId, timestamp, f)
					if err != nil {
						log.Printf("Read-only request failed for client %s: %v", client.Id, err)
					} else {
						// log.Printf("Read-only request SUCCESS for client %s: %v", client.Id, tx.fromId)
						continue
					}
				}
				// Regular write requests go to primary (with retry logic)
				index := 0
				success := false
				for !success {
					conn, err := utils.Connect(nodes[index])
					if err != nil {
						//log.Printf("Client %s could not connect to node %s for transaction, error %v\n", client.id, nodes[index], err)
						index = (index + 1) % len(nodes)
						continue
					}
					pbftClient := proto.NewPbftClient(conn)
					ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
					err = SubmitTransaction(ctx, clientListener, client, pbftClient, tx.toId, tx.amount, timestamp, f, false)
					conn.Close()
					cancel()
					if err != nil {
						//log.Println("Transaction failed", "transaction number", i+1, "client", client.id, "error", err)
						index = (index + 1) % len(nodes)
					} else {
						//log.Println("Transaction reply", reply.GetResult(), "transaction number", i+1, "client", client.id, "success")
						success = true
					}
				}
			}
		})
	}
	wg.Wait()
	//log.Println("Finished executing", len(transactions.transactions), "transactions in set", transactions.id)
}

func configureNodes(nodes map[int]bool) {
	for i := 1; i < 8; i++ {
		conn, err := utils.Connect(fmt.Sprintf("localhost:5005%d", i))
		if err != nil {
			//log.Println("Could not connect to node", i, "error", err)
			continue
		}
		defer conn.Close()
		pbftClient := proto.NewPbftClient(conn)
		ctx := context.Background()
		if nodes[i] {
			//log.Printf("Resurrecting node n%d\n", i)
			_, err := pbftClient.KillRessurrect(ctx, &proto.KillRessurrectRequest{
				Alive: true,
			})
			if err != nil {
				log.Println("Could not resurrect node", i, "error", err)
				continue
			}
		} else {
			//log.Printf("Killing node n%d\n", i)
			_, err := pbftClient.KillRessurrect(ctx, &proto.KillRessurrectRequest{
				Alive: false,
			})
			if err != nil {
				log.Println("Could not kill node", i, "error", err)
				continue
			}
		}
	}
}

func examineNodes(nodes []string) {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println("\n-- Enter a command --")
		fmt.Println("1. PrintDB")
		fmt.Println("2. PrintLog")
		fmt.Println("3. PrintState")
		fmt.Println("4. PrintView")
		fmt.Println("5. Exit")
		fmt.Println("6. Kill Leader")
		fmt.Println("7. Resurrect Node")
		fmt.Print("> ")

		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)
		switch input {
		case "1":
			utils.CallPrintDB(nodes)
		case "2":
			utils.CallPrintLog(nodes)
		case "3":
			// get sequence number from user
			fmt.Print("Enter sequence number: ")
			seqInput, _ := reader.ReadString('\n')
			seqInput = strings.TrimSpace(seqInput)
			seq, _ := strconv.ParseInt(seqInput, 10, 64)
			utils.CallPrintStatus(nodes, seq)
		case "4":
			utils.CallPrintView(nodes)
		case "5":
			return
		case "6":
			utils.CallKillLeader(nodes)
		case "7":
			fmt.Print("Enter node number to resurrect (1-7): ")
			nodeInput, _ := reader.ReadString('\n')
			nodeInput = strings.TrimSpace(nodeInput)
			nodeNum, err := strconv.Atoi(nodeInput)
			if err != nil || nodeNum < 1 || nodeNum > 5 {
				fmt.Println("Invalid node number")
				continue
			}
			conn, err := utils.Connect(fmt.Sprintf("localhost:5005%d", nodeNum))
			if err != nil {
				//log.Println("Could not connect to node", i, "error", err)
				continue
			}
			defer conn.Close()
			pbftClient := proto.NewPbftClient(conn)
			ctx := context.Background()
			_, err = pbftClient.KillRessurrect(ctx, &proto.KillRessurrectRequest{
				Alive: true,
			})
			if err != nil {
				log.Println("Could not resurrect node", nodeNum, "error", err)
				continue
			}
		default:
			fmt.Println("Invalid command")
		}
	}
}

func segmentAndRunTransactions(transactions TransactionSet, clientListener *ClientServer, nodes []string) {
	var batchTransactions []TransactionInfo

	for _, tx := range transactions.transactions {
		if tx.fromId == "LF" && tx.toId == "LF" && tx.amount == 0 {
			//log.Printf("Segmenting transactions at index %d\n", i)
			fireTransactionsInParallel(TransactionSet{
				id:           transactions.id,
				transactions: batchTransactions,
				nodes:        transactions.nodes,
			}, clientListener, nodes)
			batchTransactions = []TransactionInfo{}
			utils.CallKillLeader(nodes)
			continue
		}
		batchTransactions = append(batchTransactions, tx)
	}
	if len(batchTransactions) > 0 {
		// log.Printf("Firing remaining %d transactions\n", len(batchTransactions))
		fireTransactionsInParallel(TransactionSet{
			id:           transactions.id,
			transactions: batchTransactions,
			nodes:        transactions.nodes,
		}, clientListener, nodes)
	}
}

func main() {
	csvPath := flag.String("csv", "transactions.csv", "Path to the CSV file containing transactions")
	clientPort := flag.Int("port", 50058, "Base port for client listener")
	flag.Parse()

	atomic.StoreInt64(&timestampCounter, time.Now().UnixNano())

	allClientIDs := []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}
	nodes := []string{"localhost:50051", "localhost:50052", "localhost:50053", "localhost:50054", "localhost:50055", "localhost:50056", "localhost:50057"}

	clientKeys := make(map[string]*rsa.PrivateKey)
	replicaKeys := make(map[string]*rsa.PublicKey)

	for _, id := range allClientIDs {
		path := fmt.Sprintf("keys/%s.private", id)
		privKey, err := utils.LoadPrivateKey(path)
		if err != nil {
			log.Fatalf("Failed load private key %s: %v", id, err)
		}
		clientKeys[id] = privKey
		log.Printf("Loaded private key for %s", id)
	}

	for _, node := range nodes {
		path := fmt.Sprintf("keys/%s.pub", node)
		pubKey, err := utils.LoadPublicKey(path)
		if err != nil {
			log.Fatalf("Failed load public key %s: %v", node, err)
		}
		replicaKeys[node] = pubKey
		log.Printf("Loaded public key for %s", node)
	}

	clientListenAddr := fmt.Sprintf("localhost:%d", *clientPort)
	clientServer := &ClientServer{
		Clients:    make(map[string]*ClientInstance),
		ListenAddr: clientListenAddr,
		nodeKeys:   replicaKeys,
	}

	for _, id := range allClientIDs {
		clientServer.Clients[id] = &ClientInstance{
			Id:              id,
			Timeout:         time.Second,
			PrivateKey:      clientKeys[id],
			PendingRequests: make(map[int64]chan *proto.Reply),
		}
	}

	go startServer(clientServer)

	file, err := os.Open(*csvPath)
	if err != nil {
		log.Fatalln("Failed to open CSV file", "error", err)
		return
	}
	defer file.Close()

	records, err := readCSV(file)

	if err != nil {
		log.Fatalln("Failed to read CSV file", "error", err)
		return
	}

	transactionSets, err := preProcess(records)
	if err != nil {
		log.Fatalln("Failed to preprocess transactions", "error", err)
		return
	}

	scanner := bufio.NewScanner(os.Stdin)

	for set, transactions := range transactionSets {
		fmt.Printf("Press 'y' to process Set %d, or 'n' to exit: ", set+1)
		scanner.Scan()
		input := scanner.Text()
		if strings.ToLower(input) == "y" {
			configureNodes(transactions.nodes)
			segmentAndRunTransactions(transactions, clientServer, nodes)
			examineNodes(nodes)
			utils.CallResetState(nodes)
		} else {
			log.Println("Exiting...")
			return
		}
	}
}
