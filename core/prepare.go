package core

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"pbft/proto"
	"pbft/utils"

	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *PbftServer) sendPrepareToCollector(collectorAddr string, request *proto.PrepareRequest) {
	client, ok := s.Connections[collectorAddr]
	if !ok {
		log.Printf("[Node: %s] Invalid collector address: %s", s.NodeId, collectorAddr)
		return
	}

	_, err := client.Prepare(context.Background(), request)
	if err != nil {
		log.Printf("[Node: %s] Error sending Prepare to %s: %v", s.NodeId, collectorAddr, err)
	}
}

func (s *PbftServer) Prepare(ctx context.Context, request *proto.PrepareRequest) (*emptypb.Empty, error) {
	s.Mu.Lock()
	log.Println("Prepare grabbing lock")
	//defer s.Mu.Unlock()
	if IsDead(s.State) || request.View != s.CurrentView {
		return nil, fmt.Errorf("invalid state or view")
	}
	replicaPublicKey, ok := s.PublicKeys[request.ReplicaId]
	if !ok {
		return nil, fmt.Errorf("unknown replica")
	}
	if !utils.VerifyPrepare(request, replicaPublicKey) {
		return nil, fmt.Errorf("invalid prepare signature")
	}
	n := request.SequenceNumber
	v := request.View

	entry, ok := s.Log[n]
	if !ok {
		return nil, fmt.Errorf("no log entry at %d", n)
	}
	if !bytes.Equal(entry.Digest, request.Digest) {
		return nil, fmt.Errorf("digest not matching")
	}
	if entry.State >= Prepared {
		return &emptypb.Empty{}, nil
	}
	collector := s.getOrCreateCollector(n, true)
	_, exists := collector.prepareVotes[request.ReplicaId]
	if exists {
		return &emptypb.Empty{}, nil
	}
	collector.prepareVotes[request.ReplicaId] = request
	log.Printf("[Primary %s] Received Prepare from %s for (v=%d, n=%d). Total prepares: %d\n", s.NodeId, request.ReplicaId, v, n, len(collector.prepareVotes))

	requiredVotes := len(s.Peers) - s.F - 1 // n - f - 1
	if len(collector.prepareVotes) >= requiredVotes {
		log.Printf("[Primary %s] Prepare Quorum (v=%d, n=%d). Broadcasting Certificate", s.NodeId, v, n)
		entry.State = Prepared
		cert := &proto.PrepareCertificate{
			View:           v,
			SequenceNumber: n,
			Digest:         entry.Digest,
		}
		for _, vote := range collector.prepareVotes {
			cert.PrepareRequests = append(cert.PrepareRequests, vote)
		}

		log.Println("Prepare releasing lock")
		s.Mu.Unlock()
		for _, peerAddr := range s.Peers {
			if peerAddr == s.NodeId {
				continue
			}
			go s.broadcastPrepareCert(peerAddr, cert)
		}

		s.Mu.Lock()
		log.Println("Prepare grabbing lock")
		commitRequest := &proto.CommitRequest{
			View:           v,
			SequenceNumber: n,
			Digest:         entry.Digest,
			ReplicaId:      s.NodeId,
		}
		signature, err := utils.SignCommit(commitRequest, s.PrivateKey)
		if err == nil {
			commitRequest.Signature = signature
			commitCollector := s.getOrCreateCollector(n, false)
			commitCollector.commitVotes[s.NodeId] = commitRequest
		} else {
			log.Printf("Error signing self commit n=%d", n)
		}
	}
	s.Mu.Unlock()
	log.Println("Prepare releasing lock")
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) broadcastPrepareCert(peer string, cert *proto.PrepareCertificate) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}

	_, err := client.BroadcastPrepareCert(context.Background(), cert)
	if err != nil {
		log.Printf("[Node: %s] Error broadcasting PrepareCert to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) BroadcastPrepareCert(ctx context.Context, cert *proto.PrepareCertificate) (*emptypb.Empty, error) {
	s.Mu.Lock()
	log.Println("Broadcast Prepare Cert grabbing lock")
	defer s.Mu.Unlock()
	if IsDead(s.State) || cert.View != s.CurrentView {
		return nil, fmt.Errorf("invalid state/view")
	}

	n := cert.SequenceNumber
	v := cert.View
	entry, ok := s.Log[n]
	if !ok {
		return nil, fmt.Errorf("no pre-prepare %d", n)
	}
	if entry.State >= Prepared {
		return &emptypb.Empty{}, nil
	}
	if !bytes.Equal(entry.Digest, cert.Digest) {
		return nil, fmt.Errorf("digest mismatch")
	}
	requiredVotes := len(s.Peers) - s.F
	if len(cert.PrepareRequests) < requiredVotes {
		return nil, fmt.Errorf("Insufficient certs for votes")
	}

	voters := make(map[string]bool)
	for _, vote := range cert.PrepareRequests {
		// what if key not there
		if voters[vote.ReplicaId] {
			continue
		}
		replicaPublicKey, ok := s.PublicKeys[vote.ReplicaId]
		if !ok {
			return nil, fmt.Errorf("unknown replica in certificate")
		}
		if !utils.VerifyPrepare(vote, replicaPublicKey) {
			return nil, fmt.Errorf("invalid cert signature from %s", vote.ReplicaId)
		}
		voters[vote.ReplicaId] = true
	}
	if len(voters) < requiredVotes {
		return nil, fmt.Errorf("insufficient unique cert votes")
	}

	log.Printf("[Replica %s] Prepare Certificate OK (v=%d, n=%d)", s.NodeId, v, n)
	entry.State = Prepared
	entry.PrepareCert = cert

	commitRequest := &proto.CommitRequest{
		View:           v,
		SequenceNumber: n,
		Digest:         cert.Digest,
		ReplicaId:      s.NodeId,
	}
	sig, err := utils.SignCommit(commitRequest, s.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("falied to sign commit: %w", &err)
	}
	commitRequest.Signature = sig

	collectorAddr := s.Peers[int(v)%len(s.Peers)]
	go s.sendCommitToCollector(collectorAddr, commitRequest)
	return &emptypb.Empty{}, nil
}
