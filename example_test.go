package imap_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-imap"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(imap.Version != "")
	// Output: true
}
