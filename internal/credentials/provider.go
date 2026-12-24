// Package credentials constructs only credential providers approved by analysis.
package credentials

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/ssocreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/k-taketani-job/cred-origin/internal/analyze"
)

var (
	// ErrUnavailable indicates that the selected credential provider could not be constructed.
	ErrUnavailable = errors.New("selected credentials are unavailable")
	// ErrSSOSessionUnavailable indicates that AWS SDK for Go v2 could not use the cached SSO session.
	ErrSSOSessionUnavailable = errors.New("selected SSO session is unavailable; run aws sso login explicitly")
	// ErrAssumeRoleUnavailable indicates that the SDK could not resolve the selected role credentials.
	ErrAssumeRoleUnavailable = errors.New("selected AssumeRole credentials are unavailable")
)

type defaultConfigLoader func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error)

// Provider constructs the selected provider without retrieving credentials.
func Provider(ctx context.Context, options analyze.Options, result analyze.Result) (aws.CredentialsProvider, error) {
	return providerWithLoader(ctx, options, result, awsconfig.LoadDefaultConfig)
}

func providerWithLoader(
	ctx context.Context,
	options analyze.Options,
	result analyze.Result,
	load defaultConfigLoader,
) (aws.CredentialsProvider, error) {
	selected, ok := selectedFinding(result)
	if !ok {
		return nil, ErrUnavailable
	}

	if selected.Type == "assume-role" {
		if result.RoleChain == nil {
			return nil, ErrUnavailable
		}
		return chainProvider(result, nil)
	}
	if selected.Type == "sso" {
		cfg, err := load(
			ctx,
			awsconfig.WithSharedConfigProfile(result.Profile),
			awsconfig.WithSharedConfigFiles([]string{options.ConfigPath}),
			awsconfig.WithSharedCredentialsFiles([]string{options.CredentialsPath}),
			awsconfig.WithEC2IMDSClientEnableState(imds.ClientDisabled),
			awsconfig.WithRetryMaxAttempts(2),
		)
		if err != nil || cfg.Credentials == nil {
			return nil, ErrUnavailable
		}
		return safeSDKProvider{provider: cfg.Credentials, providerType: selected.Type}, nil
	}

	credentials, err := staticCredentials(ctx, options, result, selected.Source)
	if err != nil || !credentials.HasKeys() {
		return nil, ErrUnavailable
	}
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return credentials, nil
	}), nil
}

func selectedFinding(result analyze.Result) (analyze.Finding, bool) {
	for _, finding := range result.Findings {
		if finding.State == analyze.StateSelected {
			return finding, true
		}
	}
	return analyze.Finding{}, false
}

func staticCredentials(
	ctx context.Context,
	options analyze.Options,
	result analyze.Result,
	source string,
) (aws.Credentials, error) {
	switch source {
	case "environment":
		return aws.Credentials{
			AccessKeyID:     options.Environment["AWS_ACCESS_KEY_ID"],
			SecretAccessKey: options.Environment["AWS_SECRET_ACCESS_KEY"],
			SessionToken:    options.Environment["AWS_SESSION_TOKEN"],
			Source:          "environment",
		}, nil
	case "shared-credentials":
		shared, err := loadSharedConfig(ctx, options.CredentialsPath, result.Profile, false)
		return shared.Credentials, err
	case "shared-config":
		shared, err := loadSharedConfig(ctx, options.ConfigPath, result.Profile, true)
		return shared.Credentials, err
	default:
		return aws.Credentials{}, ErrUnavailable
	}
}

func loadSharedConfig(ctx context.Context, path, profile string, configFile bool) (awsconfig.SharedConfig, error) {
	return awsconfig.LoadSharedConfigProfile(ctx, profile, func(options *awsconfig.LoadSharedConfigOptions) {
		if configFile {
			options.ConfigFiles = []string{path}
			options.CredentialsFiles = []string{}
			return
		}
		options.ConfigFiles = []string{}
		options.CredentialsFiles = []string{path}
	})
}

type safeSDKProvider struct {
	provider     aws.CredentialsProvider
	providerType string
}

// Compose SDK providers from the analyzed snapshot. Reloading the profile here
// would allow a changed shared file to select a different provider.
func chainProvider(result analyze.Result, client aws.HTTPClient) (aws.CredentialsProvider, error) {
	chain := result.RoleChain
	config := aws.Config{
		Region:     result.Region,
		HTTPClient: client,
		Retryer: func() aws.Retryer {
			return retry.NewStandard(func(o *retry.StandardOptions) { o.MaxAttempts = 2 })
		},
	}
	terminal := chain.Terminal
	if keys := terminal.Credentials; keys.HasKeys() {
		config.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return keys, nil
		})
	} else {
		ssoConfig := config
		ssoConfig.Region = terminal.SSORegion
		var options []func(*ssocreds.Options)
		if session := terminal.SSOSession; session != nil {
			ssoConfig.Region = session.SSORegion
			path, err := ssocreds.StandardCachedTokenFilepath(session.Name)
			if err != nil {
				return nil, ErrSSOSessionUnavailable
			}
			tokens := ssocreds.NewSSOTokenProvider(ssooidc.NewFromConfig(ssoConfig), path)
			options = append(options, func(o *ssocreds.Options) {
				o.SSOTokenProvider = tokens
				o.CachedTokenFilepath = path
			})
		}
		if ssoConfig.Region == "" {
			return nil, ErrSSOSessionUnavailable
		}
		provider := ssocreds.New(sso.NewFromConfig(ssoConfig), terminal.SSOAccountID, terminal.SSORoleName, terminal.SSOStartURL, options...)
		config.Credentials = aws.NewCredentialsCache(safeSDKProvider{provider: provider, providerType: "sso"})
	}
	for i := len(chain.Hops) - 1; i >= 0; i-- {
		role := chain.Hops[i]
		provider := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(config), role.RoleARN, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = role.RoleSessionName
			if role.ExternalID != "" {
				o.ExternalID = aws.String(role.ExternalID)
			}
			// Match the pinned SDK's shared-profile duration handling.
			if role.RoleDurationSeconds != nil && *role.RoleDurationSeconds/time.Minute > 15 {
				o.Duration = *role.RoleDurationSeconds
			}
		})
		config.Credentials = aws.NewCredentialsCache(safeSDKProvider{provider: provider, providerType: "assume-role"})
	}
	return config.Credentials, nil
}

func (provider safeSDKProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	credentials, err := provider.provider.Retrieve(ctx)
	if err != nil {
		if errors.Is(err, ErrSSOSessionUnavailable) {
			return aws.Credentials{}, ErrSSOSessionUnavailable
		}
		if provider.providerType == "assume-role" {
			return aws.Credentials{}, ErrAssumeRoleUnavailable
		}
		return aws.Credentials{}, ErrSSOSessionUnavailable
	}
	return credentials, nil
}
