// evchannel-auditscan scans eva-signerd audit journals (signer-audit-*.jsonl)
// for LOCK-S equivocation evidence: two "signed" slock entries for the same
// (role, session_hash, epoch). It is DETECTIVE only (PO-IM4 candidate C5-lite):
// it changes neither the signer nor the protocol, and it can only see journals
// it is given. A compromised application that runs a signer with its own audit
// directory evades it unless journals are collected by a separate, trusted
// identity (see SECURITY.md).
//
// Usage: evchannel-auditscan DIR [DIR...]   (exit 0 clean, 2 equivocation, 1 error)
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"vtmlabs.local/evachannel/internal/auditscan"
)

func main() {
	strict := flag.Bool("strict", false, "require nonempty, structurally consistent supplied journals; not authenticated")
	flag.Parse()
	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: evchannel-auditscan [-strict] DIR [DIR...]")
		os.Exit(1)
	}
	if *strict {
		if err := auditscan.ValidateJournals(flag.Args()...); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	r, err := auditscan.Scan(flag.Args()...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(out))
	if len(r.Equivocations) > 0 {
		os.Exit(2)
	}
	if *strict && (r.Files == 0 || r.LockSigned == 0 || r.Malformed != 0 || r.LockConflicts != 0 || len(r.SequenceAnomalies) != 0) {
		os.Exit(1)
	}
}
