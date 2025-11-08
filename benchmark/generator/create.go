package main

import (
	"encoding/csv"
	"flag"
	"log"
	"math/rand"
	"os"
	"strconv"
	"time"
)

// txWeight defines the name and probability weight of a transaction
type txWeight struct {
	txType string
	weight float64
}

// Uniform distribution: 20% for each of the 5 transaction types
var mixUniform = []txWeight{
	{"bal", 20},
	{"dc", 20},
	{"ts", 20},
	{"amg", 20},
	{"wc", 20},
}

// Read-heavy distribution: 60% read-only (Balance) and 10% for each update
var mixReadHeavy = []txWeight{
	{"bal", 60},
	{"dc", 10},
	{"ts", 10},
	{"amg", 10},
	{"wc", 10},
}

var (
	hotNames  []string
	coldNames []string
	r         *rand.Rand
)

func main() {
	totalTx := flag.Int("total", 1000, "Total number of transactions to generate.")
	mixType := flag.String("mix", "uniform", "Transaction mix: 'uniform' or 'read-heavy'.")
	outputFile := flag.String("o", "data/load.csv", "Output CSV file name.")
	hotPercent := flag.Int("hotPercent", 90, "Percentage (0-100) of transactions to target the 'hot' set.")

	totalNames := flag.Int("totalNames", 10, "Total number of unique customer names (accounts) to use.")
	hotspotSize := flag.Int("hotspotSize", 4, "Number of names to be considered 'hot' (e.g., 100 for low, 10 for high).")

	flag.Parse()

	if *hotspotSize >= *totalNames {
		log.Fatalf("-hotspotSize (%d) must be smaller than -totalNames (%d).", *hotspotSize, *totalNames)
	}

	log.Printf("Generating %d total names...", *totalNames)
	for i := 1; i <= *hotspotSize; i++ {
		hotNames = append(hotNames, string(rune('A'+i-1)))
	}
	for i := *hotspotSize + 1; i <= *totalNames; i++ {
		coldNames = append(coldNames, string(rune('A'+i-1)))
	}

	var selectedMix []txWeight
	switch *mixType {
	case "uniform":
		selectedMix = mixUniform
		log.Printf("Using 'uniform' (high update) transaction mix.")
	case "read-heavy":
		selectedMix = mixReadHeavy
		log.Printf("Using 'read-heavy' (low update) transaction mix.")
	default:
		log.Fatalf("Unknown mix type: %s. Use 'uniform' or 'read-heavy'.", *mixType)
	}

	log.Printf("Data Contention: %d%% of transactions will access %d hot names (%s to %s).", *hotPercent, len(hotNames), hotNames[0], hotNames[len(hotNames)-1])
	log.Printf(" %d%% will access %d cold names (%s to %s).", 100-*hotPercent, len(coldNames), coldNames[0], coldNames[len(coldNames)-1])

	file, err := os.Create(*outputFile)
	if err != nil {
		log.Fatalf("Failed to create file: %v", err)
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	r = rand.New(rand.NewSource(time.Now().UnixNano()))

	headerRow := []string{"type", "name", "value", "timestamp"}
	if err := writer.Write(headerRow); err != nil {
		log.Printf("Warning: failed to write header row: %v", err)
	}

	for i := 0; i < *totalTx; i++ {
		txType := selectRandomTx(selectedMix)
		record := generateRecord(txType, *hotPercent)
		if err := writer.Write(record); err != nil {
			log.Printf("Warning: failed to write record: %v", err)
		}
	}

	log.Printf("Successfully generated %d transactions in '%s'.", *totalTx, *outputFile)
}

// selectRandomTx uses weighted random selection to pick a transaction type
func selectRandomTx(mix []txWeight) string {
	var totalWeight float64
	for _, tw := range mix {
		totalWeight += tw.weight
	}

	choice := r.Float64() * totalWeight

	for _, tw := range mix {
		if choice < tw.weight {
			return tw.txType
		}
		choice -= tw.weight
	}
	return mix[len(mix)-1].txType
}

// getName is a helper to select a name based on hotspot probability
func getName(hotPercent int) string {
	if r.Intn(100) < hotPercent {
		return hotNames[r.Intn(len(hotNames))]
	}
	// Return a random name from the cold set
	return coldNames[r.Intn(len(coldNames))]
}

// generateRecord creates a valid CSV row for a given transaction type
func generateRecord(txType string, hotPercent int) []string {
	getValue := func() string {
		return strconv.Itoa(r.Intn(500) + 1)
	}
	getTxValue := func() string {
		return strconv.Itoa(r.Intn(501) - 250)
	}
	// return a slice of strings with the transaction type, name, value, and timestamp
	switch txType {
	case "bal": // type,name,value,timestamp
		return []string{"bal", getName(hotPercent), "0", "0"}
	case "dc": // type,name,value,timestamp
		return []string{"dc", getName(hotPercent), getValue(), "0"}
	case "ts": // type,name,value,timestamp
		return []string{"ts", getName(hotPercent), getTxValue(), "0"}
	case "amg": // type,name1,name2,timestamp
		// Amg moves funds from N1 (hot) to N2 (hot/cold)
		return []string{"amg", getName(hotPercent), getName(50), "0"}
	case "wc": // type,name,value,timestamp
		return []string{"wc", getName(hotPercent), getValue(), "0"}
	default:
		return []string{"bal", hotNames[0], "0", "0"}
	}
}
