package core

import (
	"context"
	"fmt"
	"log"
	"pbft/proto"
	"pbft/utils"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *PbftServer) ClientRequest(ctx context.Context, request *proto.Request) (*emptypb.Empty, error) {
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("ClientRequest from %s for (ts=%d)", request.ClientId, request.Timestamp))
	s.Mu.Unlock()

	s.Mu.RLock()
	if IsDead(s.State) {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("node %s is dead", s.NodeId)
	}
	if s.State == ViewChanging {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("node is in view changing state")
	}
	if s.State != Primary {
		s.Mu.RUnlock()
		s.Mu.Lock()
		if s.requestTimer == nil {
			log.Printf("[Node %s] ClientRequest: Starting request timer due to ClientRequest in Backup state.", s.NodeId)
			s.startRequestTimer()
		}
		s.Mu.Unlock()
		return nil, fmt.Errorf("node %s is not primary", s.NodeId)
	}

	lastReply, ok := s.ClientLastReply[request.ClientId]
	if ok && request.Timestamp <= lastReply {
		log.Printf("[Primary %s] Rejecting duplicate request from client %s (ts: %d <= last: %d)", s.NodeId, request.ClientId, request.Timestamp, lastReply)

		// Check if there are pending requests before stopping timer
		lastExecSeq := s.LastExecSeq
		currentState := s.State
		s.Mu.RUnlock()

		// Check if there are any pending requests (log entries > LastExecSeq)
		hasPending := false
		s.LogMu.RLock()
		for seq, entry := range s.Log {
			if seq > lastExecSeq && entry.State >= PrePrepared {
				hasPending = true
				break
			}
		}
		s.LogMu.RUnlock()

		// Stop timer only if no pending requests and we're in Backup state
		if !hasPending {
			s.Mu.Lock()
			if s.requestTimer != nil && currentState == Backup {
				s.stopRequestTimer()
			}
			s.Mu.Unlock()
		}

		go s.sendReplyToClient(request, true, "Duplicate or old timestamp")

		return &emptypb.Empty{}, nil
	}

	myNodeID := s.NodeId
	myPrivateKey := s.PrivateKey
	peers := s.Peers
	s.Mu.RUnlock()

	log.Printf("[Primary %s] Received ClientRequest from %s (ts: %d)\n", myNodeID, request.ClientId, request.Timestamp)

	clientPubKey, ok := s.PublicKeys[request.ClientId]
	if !ok {
		return nil, fmt.Errorf("unknown client ID: %s", request.ClientId)
	}

	if !utils.VerifyRequest(request, clientPubKey) {
		return nil, fmt.Errorf("invalid client signature")
	}

	requestDigest := utils.Digest(request)
	s.Mu.Lock()
	s.SequenceNumber++
	n := s.SequenceNumber
	v := s.CurrentView
	equivocationSeq := s.SequenceNumber
	for _, peerAddr := range peers {
		if peerAddr == myNodeID {
			continue
		}
		if s.shouldEquivocate(peerAddr) {
			s.SequenceNumber++
			equivocationSeq = s.SequenceNumber
			break
		}
	}
	s.Mu.Unlock()

	log.Printf("[Primary %s] Received ClientRequest. Assigning (v=%d, n=%d)\n", myNodeID, v, n)

	// Attack: Timing - delay sending messages
	if s.shouldDelayTiming() {
		delay := s.getTimingDelay()
		log.Printf("[Primary %s] ATTACK: Timing - delaying PrePrepare by %v", myNodeID, delay)
		time.Sleep(delay)
	}

	// Create the standard PrePrepare for log entry (sequence n) - do this before acquiring lock
	prePrepareForLog := &proto.PrePrepareRequest{
		View:           v,
		SequenceNumber: n,
		Digest:         requestDigest,
		Request:        request,
	}

	// Sign normally for log entry (even if we'll send invalid signatures to peers)
	sig, err := utils.SignPrePrepare(prePrepareForLog, myPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign PrePrepare: %w", err)
	}
	prePrepareForLog.Signature = sig

	// Check if entry already exists and preserve higher state (grab write lock to prevent race)
	s.LogMu.Lock()
	existingEntry, exists := s.Log[n]
	if exists && existingEntry.State > PrePrepared {
		// Don't downgrade state - entry already has higher state
		log.Printf("[Primary %s] ClientRequest: Entry n=%d already has state %s, not downgrading to PrePrepared", myNodeID, n, existingEntry.State)
		// Create new entry preserving existing state and certificates
		entry := NewPbftLogEntry(n, v, request, requestDigest)
		entry.State = existingEntry.State
		entry.PrePrepare = prePrepareForLog
		// Preserve existing certificates and other fields if they exist
		if existingEntry.PrepareCert != nil {
			entry.PrepareCert = existingEntry.PrepareCert
		}
		if existingEntry.CommitCert != nil {
			entry.CommitCert = existingEntry.CommitCert
		}
		s.Log[n] = entry
	} else {
		// Create new entry with PrePrepared state
		entry := NewPbftLogEntry(n, v, request, requestDigest)
		entry.State = PrePrepared
		entry.PrePrepare = prePrepareForLog
		s.Log[n] = entry
	}
	s.LogMu.Unlock()

	// Send PrePrepare to all backups
	for _, peerAddr := range peers {
		if peerAddr == s.NodeId {
			continue
		}
		// Attack: In-Dark - don't send to certain nodes
		if !s.shouldSendToInDark(peerAddr) {
			log.Printf("[Primary %s] ATTACK: InDark - not sending PrePrepare to %s", myNodeID, peerAddr)
			continue
		}

		// Attack: Equivocation - send different sequence numbers to different nodes
		prePrepareSeq := n
		if s.shouldEquivocate(peerAddr) {
			prePrepareSeq = equivocationSeq
		}

		prePrepareMessage := &proto.PrePrepareRequest{
			View:           v,
			SequenceNumber: prePrepareSeq,
			Digest:         requestDigest,
			Request:        request,
		}

		// Attack: Invalid Signature
		if s.shouldInvalidSignature() {
			prePrepareMessage.Signature = []byte("invalid_signature")
			log.Printf("[Primary %s] ATTACK: InvalidSignature - sending invalid signature to %s", myNodeID, peerAddr)
		} else {
			sig, err := utils.SignPrePrepare(prePrepareMessage, myPrivateKey)
			if err != nil {
				log.Printf("[Primary %s] Failed to sign PrePrepare: %v", myNodeID, err)
				continue
			}
			prePrepareMessage.Signature = sig
		}

		go s.sendPrePrepare(peerAddr, prePrepareMessage)
	}
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) ReadClientRequest(ctx context.Context, request *proto.Request) (*emptypb.Empty, error) {
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("ReadClientRequest from %s for (ts=%d)", request.ClientId, request.Timestamp))
	s.Mu.Unlock()
	var message string
	var result bool = false
	s.Mu.RLock()
	if IsDead(s.State) || s.State == ViewChanging {
		s.Mu.RUnlock()
		message = fmt.Sprintf("node %s is not in a stable state (%s)", s.NodeId, s.State)
		go s.sendReplyToClient(request, result, message)
		return &emptypb.Empty{}, nil
	}

	log.Printf("[Node %s] Received ReadClientRequest from %s (ts: %d)\n", s.NodeId, request.ClientId, request.Timestamp)
	clientPubKey, ok := s.PublicKeys[request.ClientId]
	if !ok {
		s.Mu.RUnlock()
		message = fmt.Sprintf("unknown client ID: %s", request.ClientId)
		go s.sendReplyToClient(request, result, message)
		return &emptypb.Empty{}, nil
	}

	if !utils.VerifyRequest(request, clientPubKey) {
		s.Mu.RUnlock()
		message = "invalid client signature"
		go s.sendReplyToClient(request, result, message)
		return &emptypb.Empty{}, nil
	}
	s.Mu.RUnlock()

	balanceStr, err := s.RedisClient.Get(ctx, request.GetTransaction().FromClientId).Result()
	if err == redis.Nil {
		balanceStr = "10"
		message = balanceStr
		result = true
	} else if err != nil {
		message = fmt.Sprintf("internal DB error: %v", err)
	} else {
		message = balanceStr
		result = true
	}

	go s.sendReplyToClient(request, result, message)
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) RegisterClientKeys(ctx context.Context, request *proto.RegisterClientKeysRequest) (*emptypb.Empty, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	log.Printf("[Node %s] Registering %d client public keys", s.NodeId, len(request.ClientKeys))

	registeredCount := 0
	errorCount := 0

	for _, clientKey := range request.ClientKeys {
		// Parse the PEM-encoded public key
		publicKey, err := utils.ParsePublicKeyFromPEM(clientKey.PublicKeyPem)
		if err != nil {
			log.Printf("[Node %s] Failed to parse public key for client %s: %v", s.NodeId, clientKey.ClientId, err)
			errorCount++
			continue
		}

		// Update the PublicKeys map
		s.PublicKeys[clientKey.ClientId] = publicKey
		registeredCount++

		if registeredCount%1000 == 0 {
			log.Printf("[Node %s] Registered %d client keys so far...", s.NodeId, registeredCount)
		}
	}

	log.Printf("[Node %s] Successfully registered %d client keys, %d errors", s.NodeId, registeredCount, errorCount)

	return &emptypb.Empty{}, nil
}

func (s *PbftServer) sendReplyToClient(request *proto.Request, result bool, message string) {
	// Attack: Crash - Don't send reply messages to clients (for read-only requests)
	if s.shouldCrash() {
		log.Printf("[Node %s] ATTACK: Crash - not sending reply to client %s", s.NodeId, request.ClientId)
		return
	}

	clientConnection, ok := s.ClientConn[s.ClientAddress]
	if !ok {
		log.Printf("Client connection not found for address: %s", s.ClientAddress)
		return
	}
	if result {
		s.Mu.Lock()
		lastReply, ok := s.ClientLastReply[request.ClientId]
		// Only update if this request's timestamp is newer
		if !ok || request.Timestamp > lastReply {
			s.ClientLastReply[request.ClientId] = request.Timestamp
		}
		s.Mu.Unlock()
	}
	s.Mu.RLock()
	v := s.CurrentView
	myPrivateKey := s.PrivateKey
	myNodeId := s.NodeId
	s.Mu.RUnlock()

	reply := &proto.Reply{
		View:      v,
		Timestamp: request.Timestamp,
		ClientId:  request.ClientId,
		ReplicaId: myNodeId,
		Result:    result,
		Message:   message,
	}

	sig, err := utils.SignReply(reply, myPrivateKey)
	if err != nil {
		log.Printf("Error signing reply for client %s: %v", request.ClientId, err)
		return
	}
	reply.Signature = sig

	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
	defer cancel()

	_, err = clientConnection.ClientReply(ctx, reply)
	if err != nil {
		log.Printf("Error sending reply to client %s: %v", request.ClientId, err)
	} else {
		log.Printf("[Node %s] Sent reply to client %s for request (v=%d, ts=%d)", myNodeId, request.ClientId, v, request.Timestamp)
	}
}
