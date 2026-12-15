// Command claimward-devices is the offline administration tool of the approved
// device list (docs/design/device-approval.md, sections 6.4 and 6.6): it
// generates the signing key, approves and revokes machine keys, renews the
// list and shows it. The signed file is the working state: every command
// verifies it, changes it and signs it again, so there is no plaintext copy to
// drift.
package main

import (
	"fmt"
	"os"
)

// osExit is replaceable so a test can run main.
var osExit = os.Exit

func main() {
	root := RootCmd()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "claimward-devices:", err)
		osExit(1)
	}
}
