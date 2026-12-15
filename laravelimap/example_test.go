package laravelimap_test

import (
	"fmt"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-imap/laravelimap"
)

// ExampleNew shows registering the IMAP package in a Laravel for Go application.
func ExampleNew() {
	pkg := laravelimap.New(func(cfg *laravelimap.Config) {
		cfg.Disk = "local"
	})
	fmt.Println(pkg != nil)
	_ = laravel.Options{
		Packages: []laravel.Package{pkg},
	}
	// Output: true
}
