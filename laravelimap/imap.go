package laravelimap

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/storage"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

// Package installs IMAP client management, Laravel event hooks, and the imap:idle
// command into a Laravel for Go application (PHP equivalent: LaravelServiceProvider).
type Package struct {
	configure []func(cfg *Config)
}

// New returns a [*Package]. Each configure callback runs after IMAP_* environment
// variables have been read.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates configuration and registers the IMAP manager service and
// optional imap:idle console command in app.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelimap: package is nil; construct it with New")
	}
	cfg := DefaultConfig()
	cfg.readFrom(app.Env())
	if err := app.Env().Err(); err != nil {
		return fmt.Errorf("laravelimap: %w", err)
	}
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("laravelimap: %w", err)
	}
	mgr, err := imap.NewClientManager(cfg.ToCoreConfig())
	if err != nil {
		return fmt.Errorf("laravelimap: %w", err)
	}
	app.Services(&service{
		manager: mgr,
		config:  cfg.Clone(),
	})
	if cfg.RegisterIdleCommand {
		app.Commands(NewIdleCommand())
	}
	return nil
}

type service struct {
	manager *imap.ClientManager
	config  Config
}

func serviceFrom(ctx context.Context) *service {
	return laravel.ServicesOf[*service](ctx)
}

// Manager returns the application's registered [*imap.ClientManager]
// (PHP equivalent: Webklex\IMAP\Facades\Client facade accessor).
func Manager(ctx context.Context) *imap.ClientManager {
	return serviceFrom(ctx).manager
}

// ConfigFrom returns a copy of the application's validated [Config].
func ConfigFrom(ctx context.Context) Config {
	return serviceFrom(ctx).config.Clone()
}

// Account resolves a named IMAP account (or the default account when name is omitted)
// and wires Laravel event dispatching for ctx (PHP equivalent: Client::account($name)).
func Account(ctx context.Context, name ...string) (*imap.Client, error) {
	svc := serviceFrom(ctx)
	acctName := ""
	if len(name) > 0 {
		acctName = name[0]
	}
	client, err := svc.manager.Account(acctName)
	if err != nil {
		return nil, err
	}
	if svc.config.DispatchEvents {
		client.SetEventHook(func(ev imap.Event) {
			dispatchCoreEvent(ctx, ev)
		})
	}
	return client, nil
}

// Client resolves the default IMAP account client (PHP equivalent: app(Client::class)).
func Client(ctx context.Context) (*imap.Client, error) {
	return Account(ctx)
}

// Make constructs an ad-hoc IMAP client not listed in Config.Accounts
// (PHP equivalent: Client::make($options)).
func Make(ctx context.Context, acct imap.AccountConfig) (*imap.Client, error) {
	svc := serviceFrom(ctx)
	client, err := svc.manager.Make(acct)
	if err != nil {
		return nil, err
	}
	if svc.config.DispatchEvents {
		client.SetEventHook(func(ev imap.Event) {
			dispatchCoreEvent(ctx, ev)
		})
	}
	return client, nil
}

// StoredAttachment describes an IMAP attachment saved to Laravel storage.
type StoredAttachment struct {
	Path             string
	OriginalFilename string
	SafeFilename     string
	ContentType      string
	Size             int64
}

func defaultDisk(ctx context.Context) *storage.Disk {
	svc := serviceFrom(ctx)
	d := storage.From(ctx)
	if svc.config.Disk != "" {
		return d.Disk(svc.config.Disk)
	}
	return d
}

// StoreAttachment writes an IMAP attachment safely into dir on the configured Laravel
// storage disk using [imap.Attachment.SafeFilename].
func StoreAttachment(ctx context.Context, att *imap.Attachment, dir string) (StoredAttachment, error) {
	return StoreAttachmentOn(ctx, defaultDisk(ctx), att, dir)
}

// StoreAttachmentOn writes an IMAP attachment safely into dir on disk.
func StoreAttachmentOn(ctx context.Context, disk *storage.Disk, att *imap.Attachment, dir string) (StoredAttachment, error) {
	if disk == nil {
		return StoredAttachment{}, errors.New("laravelimap: storage disk is nil")
	}
	if att == nil {
		return StoredAttachment{}, imap.ErrMessageContentFetching
	}
	cleanDir, err := cleanStorageDir(dir)
	if err != nil {
		return StoredAttachment{}, err
	}
	safe := att.SafeFilename()
	dest := safe
	if cleanDir != "" {
		dest = cleanDir + "/" + safe
	}
	if err := validateStoragePath(dest); err != nil {
		return StoredAttachment{}, err
	}
	data, err := att.Content()
	if err != nil {
		return StoredAttachment{}, err
	}
	if err := disk.Put(ctx, dest, data); err != nil {
		return StoredAttachment{}, err
	}
	return StoredAttachment{
		Path:             dest,
		OriginalFilename: att.Filename,
		SafeFilename:     safe,
		ContentType:      att.ContentType,
		Size:             int64(len(data)),
	}, nil
}

func validateStoragePath(p string) error {
	if p == "" || strings.ContainsRune(p, 0) || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') {
		return fmt.Errorf("%w: %w", fs.ErrInvalid, imap.ErrPathTraversal)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: %w", fs.ErrInvalid, imap.ErrPathTraversal)
		}
	}
	return nil
}

func cleanStorageDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" || dir == "." {
		return "", nil
	}
	if strings.ContainsRune(dir, 0) || strings.HasPrefix(dir, "/") || strings.ContainsRune(dir, '\\') {
		return "", fmt.Errorf("%w: %w", fs.ErrInvalid, imap.ErrPathTraversal)
	}
	trimmed := strings.TrimRight(dir, "/")
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: %w", fs.ErrInvalid, imap.ErrPathTraversal)
		}
	}
	return trimmed, nil
}
