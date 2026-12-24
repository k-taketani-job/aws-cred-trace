package credentials

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/ssocreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/k-taketani-job/cred-origin/internal/analyze"
)

func TestProviderConstructsSDKSSOProvidersWithoutRetrieval(t *testing.T) {
	tests := []struct {
		name   string
		config string
	}{
		{
			name: "modern",
			config: "[profile example]\nsso_session = example-session\nsso_account_id = 000000000000\nsso_role_name = ExampleRole\n" +
				"[sso-session example-session]\nsso_start_url = https://example.invalid/start\nsso_region = example-region\n",
		},
		{
			name: "legacy",
			config: "[profile example]\nsso_start_url = https://example.invalid/start\nsso_region = example-region\n" +
				"sso_account_id = 000000000000\nsso_role_name = ExampleRole\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			configPath := filepath.Join(root, "config")
			if err := os.WriteFile(configPath, []byte(test.config), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			options := analyze.Options{
				Environment:     map[string]string{"AWS_PROFILE": "example"},
				ConfigPath:      configPath,
				CredentialsPath: filepath.Join(root, "missing-credentials"),
			}
			result, err := analyze.Analyze(context.Background(), options)
			if err != nil {
				t.Fatalf("analyze: %v", err)
			}
			if _, err := Provider(context.Background(), options, result); err != nil {
				t.Fatalf("provider: %v", err)
			}
		})
	}
}

func TestProviderConstructsSDKAssumeRoleProvidersWithoutRetrieval(t *testing.T) {
	tests := []struct {
		name        string
		config      string
		credentials string
	}{
		{
			name:        "static source",
			config:      "[profile role]\nrole_arn = example-role\nsource_profile = source\n",
			credentials: "[source]\naws_access_key_id = example-access-key\naws_secret_access_key = example-secret-key\n",
		},
		{
			name: "modern SSO source",
			config: "[profile role]\nrole_arn = example-role\nsource_profile = source\n" +
				"[profile source]\nsso_session = example-session\nsso_account_id = 000000000000\nsso_role_name = ExampleRole\n" +
				"[sso-session example-session]\nsso_start_url = https://example.invalid/start\nsso_region = example-region\n",
		},
		{
			name: "legacy SSO source",
			config: "[profile role]\nrole_arn = example-role\nsource_profile = source\n" +
				"[profile source]\nsso_start_url = https://example.invalid/start\nsso_region = example-region\n" +
				"sso_account_id = 000000000000\nsso_role_name = ExampleRole\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			configPath := filepath.Join(root, "config")
			credentialsPath := filepath.Join(root, "credentials")
			if err := os.WriteFile(configPath, []byte(test.config), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if test.credentials != "" {
				if err := os.WriteFile(credentialsPath, []byte(test.credentials), 0o600); err != nil {
					t.Fatalf("write credentials: %v", err)
				}
			}
			options := analyze.Options{
				ExplicitProfile: "role",
				Environment:     map[string]string{},
				ConfigPath:      configPath,
				CredentialsPath: credentialsPath,
			}
			result, err := analyze.Analyze(context.Background(), options)
			if err != nil {
				t.Fatalf("analyze: %v", err)
			}
			if _, err := Provider(context.Background(), options, result); err != nil {
				t.Fatalf("provider: %v", err)
			}
		})
	}
}

type fakeProvider struct {
	credentials aws.Credentials
	err         error
	calls       int
}

func (provider *fakeProvider) Retrieve(context.Context) (aws.Credentials, error) {
	provider.calls++
	return provider.credentials, provider.err
}

func TestProviderConstructsSSOWithoutRetrievingCredentials(t *testing.T) {
	underlying := &fakeProvider{credentials: aws.Credentials{AccessKeyID: "example", SecretAccessKey: "example"}}
	loadCalls := 0
	provider, err := providerWithLoader(
		context.Background(),
		analyze.Options{ConfigPath: "config-path", CredentialsPath: "credentials-path"},
		selectedSSOResult(),
		func(_ context.Context, optionFns ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
			loadCalls++
			options := awsconfig.LoadOptions{}
			for _, option := range optionFns {
				if optionErr := option(&options); optionErr != nil {
					t.Fatalf("apply load option: %v", optionErr)
				}
			}
			if options.SharedConfigProfile != "example" {
				t.Fatalf("profile = %q", options.SharedConfigProfile)
			}
			if options.EC2IMDSClientEnableState != imds.ClientDisabled {
				t.Fatalf("IMDS state = %v, want disabled", options.EC2IMDSClientEnableState)
			}
			return aws.Config{Credentials: underlying}, nil
		},
	)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if loadCalls != 1 || underlying.calls != 0 {
		t.Fatalf("load calls = %d, retrieval calls = %d", loadCalls, underlying.calls)
	}

	if _, err := provider.Retrieve(context.Background()); err != nil {
		t.Fatalf("retrieve: %v", err)
	}
	if underlying.calls != 1 {
		t.Fatalf("retrieval calls = %d, want 1", underlying.calls)
	}
}

func TestSSOProviderSanitizesRetrievalFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{name: "missing cached token", err: errors.New("example cached token path must not escape")},
		{name: "expired session", err: errors.New("example refresh token must not escape")},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			underlying := &fakeProvider{err: test.err}
			provider, err := providerWithLoader(
				context.Background(),
				analyze.Options{},
				selectedSSOResult(),
				func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
					return aws.Config{Credentials: underlying}, nil
				},
			)
			if err != nil {
				t.Fatalf("provider: %v", err)
			}
			if _, err := provider.Retrieve(context.Background()); !errors.Is(err, ErrSSOSessionUnavailable) {
				t.Fatalf("error = %v, want %v", err, ErrSSOSessionUnavailable)
			}
		})
	}
}

type testHTTPClient func(*http.Request) (*http.Response, error)

func (client testHTTPClient) Do(req *http.Request) (*http.Response, error) {
	return client(req)
}

func TestAssumeRoleChainRetrievesInOrder(t *testing.T) {
	result := analyze.Result{Region: "us-east-1", RoleChain: &analyze.RoleChain{
		Hops: []awsconfig.SharedConfig{
			{RoleARN: "fixture-outer", RoleDurationSeconds: aws.Duration(time.Hour)},
			{RoleARN: "fixture-inner", RoleDurationSeconds: aws.Duration(30 * time.Minute)},
		},
		Terminal: awsconfig.SharedConfig{Credentials: aws.Credentials{AccessKeyID: "fixture-root", SecretAccessKey: "fixture-key"}},
	}}
	calls := 0
	provider, err := chainProvider(result, testHTTPClient(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		roles := []string{"fixture-inner", "fixture-outer"}
		signers := []string{"fixture-root", "fixture-result-1"}
		durations := []string{"1800", "3600"}
		if calls >= len(roles) || values.Get("Action") != "AssumeRole" ||
			values.Get("RoleArn") != roles[calls] || values.Get("DurationSeconds") != durations[calls] ||
			!strings.Contains(req.Header.Get("Authorization"), "Credential="+signers[calls]+"/") {
			t.Fatal("unexpected role request, signing source, duration, or order")
		}
		calls++
		response := fmt.Sprintf("<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>fixture-result-%d</AccessKeyId><SecretAccessKey>fixture-key</SecretAccessKey><SessionToken>fixture-token</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>", calls, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(response))}, nil
	}))
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if calls != 0 {
		t.Fatalf("requests during construction = %d, want 0", calls)
	}
	if _, err := provider.Retrieve(context.Background()); err != nil {
		t.Fatalf("retrieve: %v", err)
	}
	if calls != 2 {
		t.Fatalf("requests = %d, want 2", calls)
	}
}

func TestAssumeRoleProviderSanitizesRetrievalFailure(t *testing.T) {
	underlying := &fakeProvider{err: errors.New("private role ARN and source credentials must not escape")}
	provider := safeSDKProvider{provider: underlying, providerType: "assume-role"}
	if _, err := provider.Retrieve(context.Background()); !errors.Is(err, ErrAssumeRoleUnavailable) {
		t.Fatalf("error = %v, want %v", err, ErrAssumeRoleUnavailable)
	}
}

func selectedSSOResult() analyze.Result {
	return analyze.Result{
		Profile: "example",
		Findings: []analyze.Finding{{
			State:  analyze.StateSelected,
			Source: "shared-config",
			Type:   "sso",
		}},
	}
}

func TestChainedSSOExpiredSessionStopsBeforeSTS(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)
	session := "fixture-session"
	start := "https://example.invalid/start"
	cachePath, err := ssocreds.StandardCachedTokenFilepath(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cachePath, []byte(`{"accessToken":"fixture-private-token","expiresAt":"2000-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	result := analyze.Result{Region: "us-east-1", RoleChain: &analyze.RoleChain{
		Hops: []awsconfig.SharedConfig{{RoleARN: "fixture-outer"}, {RoleARN: "fixture-inner"}},
		Terminal: awsconfig.SharedConfig{
			SSOSession:  &awsconfig.SSOSession{Name: session, SSORegion: "us-east-1", SSOStartURL: start},
			SSORoleName: "fixture-role", SSOAccountID: "000000000000",
		},
	}}
	provider, err := chainProvider(result, testHTTPClient(func(*http.Request) (*http.Response, error) {
		t.Fatal("an expired fixture without refresh credentials attempted network access")
		return nil, errors.New("unexpected request")
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Retrieve(t.Context()); !errors.Is(err, ErrSSOSessionUnavailable) ||
		strings.Contains(err.Error(), "fixture-") {
		t.Fatalf("expected sanitized SSO session error, got %v", err)
	}
}
