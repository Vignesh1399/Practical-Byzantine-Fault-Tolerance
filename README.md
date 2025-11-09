## Getting Started
```sh
./start.sh
```
## Bonus Implemented
1. Optimistic Phase Reduction
2. Benchmarking

## References
1. https://go.dev/doc/
2. https://github.com/grpc/grpc-go/tree/master/examples/helloworld/
3. https://protobuf.dev/reference/go/go-generated/#package
4. https://gobyexample.com/
5. https://github.com/redis/go-redis
6.  Michael J Cahill, Uwe Röhm, and Alan D Fekete. Serializable isolation for snapshot databases. Transactions on Database Systems (TODS), 34(4):1–42, 2009.
7.  Miguel Castro and Barbara Liskov. Practical byzantine fault tolerance. In Symposium
on Operating Systems Design and Implementation (OSDI), pages 173–186. USENIX Association, 1999.
7. **[LLM Usage]** Used Google Gemini for:
    - Go syntax reference, generating snippets for utility functions like marshal & unmarshal data, redis helper functions. These snippets were used to understand the capabilities of the API's in a sample scratch file.
    - Creating the regex used to parse the input file with set, nodes & transactions, byzantine nodes and attacks.
    - Brainstorming about various possible scenarios in the pre-prepare, prepare, commit, View-change and New-view phases.
    - Creating the script to generate load test file (`benchmark/generator/create.go`).
    - Exchanging ideas on how to organise (directory, file structure separation) the code.

## Author
**Name:** Vignesh Ramachandran

**SBU ID:** 116522856

