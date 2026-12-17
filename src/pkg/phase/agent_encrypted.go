package phase

import (
	"context"
	"fmt"
	"strings"

	"github.com/phasehq/cli/internal/agentapi"
	sdk "github.com/phasehq/golang-sdk/v2/phase"
	"github.com/phasehq/golang-sdk/v2/phase/crypto"
)

type environmentKey struct {
	publicKey, salt, privateKey string
}

func (environmentKey) String() string   { return "[REDACTED]" }
func (environmentKey) GoString() string { return "[REDACTED]" }

func (b *AgentBackend) openKey(target agentTarget) (environmentKey, error) {
	listed := target.key
	if listed.IdentityKey == "" || listed.WrappedSalt == "" {
		return environmentKey{}, nil
	}
	const unopened = "The key this Agent holds for %s (%s) could not be opened: %w."
	salt, err := b.client.OpenSealed(listed.WrappedSalt)
	if err != nil {
		return environmentKey{}, fmt.Errorf(unopened, target.appLabel, target.envLabel, err)
	}
	key := environmentKey{publicKey: listed.IdentityKey, salt: salt}
	if listed.WrappedSeed == "" {
		return key, nil
	}
	seed, err := b.client.OpenSealed(listed.WrappedSeed)
	if err != nil {
		return environmentKey{}, fmt.Errorf(unopened, target.appLabel, target.envLabel, err)
	}
	publicKey, privateKey, err := crypto.GenerateEnvKeyPair(seed)
	if err != nil || !strings.EqualFold(publicKey, listed.IdentityKey) {
		return environmentKey{}, fmt.Errorf("The key this Agent holds for %s (%s) does not match the environment's public key. Nothing was read or written.",
			target.appLabel, target.envLabel)
	}
	key.privateKey = privateKey
	return key, nil
}

func (k environmentKey) missing(target agentTarget) error {
	if k.publicKey == "" {
		return fmt.Errorf("This Agent holds no key for the secrets of %s (%s). A member gives it one when they grant this Workflow access to the app.",
			target.appLabel, target.envLabel)
	}
	return fmt.Errorf("This Workflow may write the secrets of %s (%s) but not read them, so they cannot be decrypted here.",
		target.appLabel, target.envLabel)
}

func (k environmentKey) seal(name, value string) (agentapi.EncryptedAppSecretWrite, error) {
	encryptedKey, err := crypto.EncryptAsymmetric(name, k.publicKey)
	if err != nil {
		return agentapi.EncryptedAppSecretWrite{}, fmt.Errorf("failed to encrypt key: %w", err)
	}
	encryptedValue, err := crypto.EncryptAsymmetric(value, k.publicKey)
	if err != nil {
		return agentapi.EncryptedAppSecretWrite{}, fmt.Errorf("failed to encrypt value: %w", err)
	}
	digest, err := crypto.Blake2bDigest(name, k.salt)
	if err != nil {
		return agentapi.EncryptedAppSecretWrite{}, fmt.Errorf("failed to generate key digest: %w", err)
	}
	return agentapi.EncryptedAppSecretWrite{Key: encryptedKey, KeyDigest: digest, Value: encryptedValue, Tags: []string{}}, nil
}

func (b *AgentBackend) readEncrypted(ctx context.Context, target agentTarget, key environmentKey, path, name string) ([]agentapi.EncryptedAppSecret, error) {
	digest := ""
	if name != "" && key.salt != "" {
		digest, _ = crypto.Blake2bDigest(name, key.salt)
	}
	secrets, err := b.client.ListEncryptedAppSecrets(ctx, target.appID, target.env, path, digest)
	if err != nil {
		return nil, err
	}
	if key.privateKey == "" {
		return nil, key.missing(target)
	}
	named := secrets[:0]
	for _, secret := range secrets {
		if secret.Key, err = crypto.DecryptAsymmetric(secret.Key, key.privateKey, key.publicKey); err == nil {
			named = append(named, secret)
		}
	}
	return named, nil
}

func (b *AgentBackend) listEncrypted(ctx context.Context, target agentTarget, path, name string) ([]agentapi.AppSecret, error) {
	key, err := b.openKey(target)
	if err != nil {
		return nil, err
	}
	stored, err := b.readEncrypted(ctx, target, key, path, name)
	if err != nil {
		return nil, err
	}
	secrets := make([]agentapi.AppSecret, 0, len(stored))
	for _, secret := range stored {
		value, err := crypto.DecryptAsymmetric(secret.Value, key.privateKey, key.publicKey)
		if err != nil {
			continue
		}
		comment := ""
		if secret.Comment != "" {
			comment, _ = crypto.DecryptAsymmetric(secret.Comment, key.privateKey, key.publicKey)
		}
		secrets = append(secrets, agentapi.AppSecret{
			ID: secret.ID, Key: secret.Key, Value: value, Comment: comment,
			Path: secret.Path, Tags: secret.Tags, Type: secret.Type, Lifecycle: secret.Lifecycle,
		})
	}
	return secrets, nil
}

func (b *AgentBackend) createEncrypted(target agentTarget, opts sdk.CreateOptions) error {
	key, err := b.openKey(target)
	if err != nil {
		return err
	}
	path := opts.Path
	if path == "" {
		path = "/"
	}
	writes := []agentapi.EncryptedAppSecretWrite{}
	if key.publicKey != "" {
		for _, pair := range opts.KeyValuePairs {
			write, err := key.seal(pair.Key, pair.Value)
			if err != nil {
				return err
			}
			write.Path, write.Type = path, pair.Type
			if write.Type == "" {
				write.Type = opts.Type
			}
			writes = append(writes, write)
		}
	}
	ctx, cancel := agentContext()
	defer cancel()
	if err := b.client.CreateEncryptedAppSecrets(ctx, target.appID, target.env, writes); err != nil {
		return agentError(err)
	}
	if key.publicKey == "" {
		return key.missing(target)
	}
	return nil
}

func (b *AgentBackend) updateEncrypted(target agentTarget, opts sdk.UpdateOptions) error {
	key, err := b.openKey(target)
	if err != nil {
		return err
	}
	ctx, cancel := agentContext()
	defer cancel()
	secrets, err := b.readEncrypted(ctx, target, key, opts.SourcePath, opts.Key)
	if err != nil {
		return agentError(err)
	}
	for _, stored := range secrets {
		if stored.Key != opts.Key || (opts.SourcePath != "" && stored.Path != opts.SourcePath) {
			continue
		}
		write, err := key.seal(opts.Key, opts.Value)
		if err != nil {
			return err
		}
		write.ID, write.Path, write.Comment, write.Type = stored.ID, stored.Path, stored.Comment, opts.Type
		if opts.Value == "" {
			write.Value = stored.Value
		}
		if opts.DestinationPath != "" {
			write.Path = opts.DestinationPath
		}
		if stored.Tags != nil {
			write.Tags = stored.Tags
		}
		return agentError(b.client.UpdateEncryptedAppSecrets(ctx, target.appID, target.env, []agentapi.EncryptedAppSecretWrite{write}))
	}
	return &sdk.ErrSecretNotFound{Key: opts.Key, Path: opts.SourcePath}
}

func (b *AgentBackend) deleteEncrypted(target agentTarget, opts sdk.DeleteOptions) ([]string, error) {
	key, err := b.openKey(target)
	if err != nil {
		return nil, err
	}
	ctx, cancel := agentContext()
	defer cancel()
	secrets, err := b.readEncrypted(ctx, target, key, opts.Path, "")
	if err != nil {
		return nil, agentError(err)
	}
	var ids, notFound []string
	for _, name := range opts.KeysToDelete {
		found := false
		for _, secret := range secrets {
			if secret.Key == name && (opts.Path == "" || secret.Path == opts.Path) {
				ids, found = append(ids, secret.ID), true
				break
			}
		}
		if !found {
			notFound = append(notFound, name)
		}
	}
	if len(ids) > 0 {
		if err := b.client.DeleteEncryptedAppSecrets(ctx, target.appID, target.env, ids); err != nil {
			return nil, agentError(err)
		}
	}
	return notFound, nil
}
