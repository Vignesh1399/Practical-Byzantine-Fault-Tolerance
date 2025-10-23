package utils

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"pbft/proto"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func Connect(node string) (*grpc.ClientConn, error) {
	conn, err := grpc.NewClient(node, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Println("Failed to connect to node ", node, "error", err)
	} else {
		// log.Println("Connected to node: ", node)
		return conn, nil
	}
	return nil, fmt.Errorf("failed to connect to node %s", node)
}

func LoadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block %s", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key %s: %w", path, err)
	}
	privateKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key %s is not RSA private key", path)
	}
	return privateKey, nil
}

func LoadPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block %s", path)
	}
	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key %s: %w", path, err)
	}
	publicKey, ok := pubKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key %s is not RSA public key", path)
	}
	return publicKey, nil
}

func Digest(req *proto.Request) []byte {
	if req == nil {
		return nil
	}
	tx := req.GetTransaction()
	data := fmt.Sprintf("%s:%s:%d:%d:%s",
		tx.GetFromClientId(), tx.GetToClientId(), tx.GetAmount(),
		req.GetTimestamp(), req.GetClientId(),
	)
	hash := sha256.Sum256([]byte(data))
	return hash[:]
}

func Sign(data []byte, privateKey *rsa.PrivateKey) ([]byte, error) {
	hash := sha256.Sum256(data)
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}
	sig, err := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hash[:], opts)
	if err != nil {
		return nil, err
	}
	return sig, nil
}

func Verify(data []byte, signature []byte, pubKey *rsa.PublicKey) bool {
	if pubKey == nil {
		log.Println("Public key is nil")
		return false
	}
	hash := sha256.Sum256(data)
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}
	err := rsa.VerifyPSS(pubKey, crypto.SHA256, hash[:], signature, opts)
	return err == nil
}

func CallPrintLog(nodes []string) {
	for _, node := range nodes {
		conn, err := Connect(node)
		if err != nil {
			//log.Printf("Failed to connect to node %s: %v", node, err)
			continue
		}
		defer conn.Close()

		// client := pb.NewPbftClient(conn)
		// resp, err := client.PrintLog(context.Background(), &pb.PrintLogRequest{})
		// if err != nil {
		// 	//log.Printf("Error calling PrintLog on node %s: %v", node, err)
		// 	continue
		// }
		// log.Printf("Log from node (%s):\n%s", node, resp.GetLog())
	}
}

func CallPrintStatus(nodes []string, seq int64) {
	for _, node := range nodes {
		conn, err := Connect(node)
		if err != nil {
			//log.Printf("Failed to connect to node %s: %v", node, err)
			continue
		}
		defer conn.Close()

		// client := pb.NewPbftClient(conn)
		// resp, err := client.PrintStatus(context.Background(), &pb.PrintStatusRequest{SequenceNumber: seq})
		// if err != nil {
		// 	//log.Printf("Error calling PrintStatus on node %s: %v", node, err)
		// 	continue
		// }
		// log.Printf("Status from node (%s) for seq %d: %s", node, seq, resp.GetStatus())
	}
}

func CallPrintView(nodes []string) {
	for _, node := range nodes {
		conn, err := Connect(node)
		if err != nil {
			//log.Printf("Failed to connect to node %s: %v", node, err)
			continue
		}
		defer conn.Close()

		// client := pb.NewPbftClient(conn)
		// resp, err := client.PrintView(context.Background(), &pb.PrintLogRequest{})
		// if err != nil {
		// 	//log.Printf("Error calling PrintLog on node %s: %v", node, err)
		// 	continue
		// }
		// log.Printf("View from node (%s):\n%s", node, resp.GetLog())
	}
}

func CallPrintDB(nodes []string) {
	for _, node := range nodes {
		conn, err := Connect(node)
		if err != nil {
			//log.Printf("Failed to connect to node %s: %v", node, err)
			continue
		}
		defer conn.Close()

		// client := pb.NewPbftClient(conn)
		// resp, err := client.PrintDB(context.Background(), &pb.PrintDBRequest{})
		// if err != nil {
		// 	//log.Printf("Error calling PrintDB on node %s: %v", node, err)
		// 	continue
		// }
		// log.Printf("DB from node (%s):\n%s", node, resp.GetDbState())
	}
}

func CallKillLeader(nodes []string) {
	for _, node := range nodes {
		conn, err := Connect(node)
		if err != nil {
			//log.Printf("Failed to connect to node %s: %v", node, err)
			continue
		}
		defer conn.Close()

		// client := pb.NewPbftClient(conn)
		// _, err = client.KillLeader(context.Background(), &pb.KillLeaderRequest{})
		// if err != nil {
		// 	log.Printf("Error calling KillLeader on node %s: %v", node, err)
		// 	continue
		// } else {
		// 	log.Printf("Killed leader on node (%s)", node)
		// 	return
		// }
	}
}
