package analyze

import (
	"errors"
	"os"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

const maxRoleHops = 5

// RoleChain is the validated SDK configuration for a selected chain.
// It contains sensitive values and must never be rendered.
type RoleChain struct {
	Hops     []awsconfig.SharedConfig
	Terminal awsconfig.SharedConfig
}

type profileEdge struct {
	source string
	region string
}

// Read only the fields needed to bound SDK traversal. The SDK still owns
// credential parsing, merging, and validation.
func profileEdges(path string, config bool) (map[string]map[string]string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("shared AWS file cannot be read")
	}
	sections := map[string]map[string]string{}
	var section map[string]string
	var previous string
	var previousHasValue bool
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		head := strings.TrimSpace(beforeComment(line, "#", ";"))
		if strings.HasPrefix(head, "[") && strings.HasSuffix(head, "]") {
			name, _ := strings.CutPrefix(head, "[")
			name, _ = strings.CutSuffix(name, "]")
			name = strings.TrimSpace(name)
			if i := strings.IndexAny(name, " \t"); i >= 0 {
				name = name[:i] + " " + strings.TrimLeft(name[i:], " \t")
			}
			section = sections[name]
			if section == nil {
				section = map[string]string{}
				sections[name] = section
			}
			previous = ""
			previousHasValue = false
			continue
		}
		if section == nil {
			continue
		}
		indented := line[0] == ' ' || line[0] == '\t'
		value := line
		if !indented {
			value = beforeComment(value, " #", " ;", "\t#", "\t;")
		}
		i := strings.IndexAny(value, "=:")
		if i < 0 {
			if indented && previousHasValue {
				if current, ok := section[previous]; ok {
					section[previous] = current + "\n" + strings.TrimLeft(line, " \t")
				}
			}
			continue
		}
		key := strings.ToLower(strings.TrimSpace(value[:i]))
		value = strings.TrimSpace(value[i+1:])
		if indented && previous != "" && !previousHasValue {
			continue
		}
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[0] == value[len(value)-1] {
			value = value[1 : len(value)-1]
		}
		if indented {
			value = strings.TrimSpace(beforeComment(value, " #", " ;", "\t#", "\t;"))
		}
		previous, previousHasValue = key, value != ""
		if key == "source_profile" || key == "region" {
			section[key] = value
		}
	}
	profiles := map[string]map[string]string{}
	for name, fields := range sections {
		profile, prefixed := strings.CutPrefix(name, "profile ")
		if config && prefixed {
			profiles[profile] = fields
		} else if !prefixed && (!config || strings.EqualFold(name, "default") ||
			strings.HasPrefix(name, "services ") || strings.HasPrefix(name, "sso-session ")) {
			// The SDK keeps these sections and can resolve a source_profile
			// directly by section name.
			if _, overridden := sections["profile "+name]; !config || !overridden {
				profiles[name] = fields
			}
		}
	}
	return profiles, nil
}

func credentialsFileHasEdge(path, profile string) (bool, error) {
	profiles, err := profileEdges(path, false)
	return profiles[profile]["source_profile"] != "", err
}

func beforeComment(line string, markers ...string) string {
	for _, marker := range markers {
		line, _, _ = strings.Cut(line, marker)
	}
	return line
}

func preflightChain(options Options, profile string, shadowed bool) ([]string, profileEdge, error) {
	config, err := profileEdges(options.ConfigPath, true)
	if err != nil {
		return nil, profileEdge{}, err
	}
	root := profileEdge{source: config[profile]["source_profile"], region: config[profile]["region"]}
	if shadowed {
		return nil, root, nil
	}
	credentials, err := profileEdges(options.CredentialsPath, false)
	if err != nil {
		return nil, root, err
	}
	seen := map[string]bool{profile: true}
	var targets []string
	for {
		source := config[profile]["source_profile"]
		if value, ok := credentials[profile]["source_profile"]; ok {
			source = value
		}
		if source == "" {
			return targets, root, nil
		}
		if seen[source] || len(targets) == maxRoleHops {
			return nil, root, ErrUnsupportedAssumeRoleChain
		}
		targets = append(targets, source)
		profile, seen[source] = source, true
	}
}

func validateRoleChain(shared awsconfig.SharedConfig, targets []string) (*RoleChain, string, error) {
	chain := &RoleChain{}
	node := shared
	for i, target := range targets {
		if node.RoleARN == "" || node.SourceProfileName != target || node.Source == nil || node.Source.Profile != target {
			return nil, "", ErrInvalidAssumeRoleConfiguration
		}
		if node.MFASerial != "" {
			return nil, "assume-role-mfa", nil
		}
		if kind := unsupportedType(node); kind != "" {
			return nil, "source-profile-" + kind, nil
		}
		if i < len(targets)-1 && node.RoleDurationSeconds != nil && *node.RoleDurationSeconds > time.Hour {
			return nil, "", ErrChainedRoleDuration
		}
		next := *node.Source
		node.Source = nil
		chain.Hops = append(chain.Hops, node)
		node = next
	}
	if len(chain.Hops) == 0 || node.Source != nil || node.SourceProfileName != "" || node.RoleARN != "" {
		return nil, "", ErrInvalidAssumeRoleConfiguration
	}
	if kind := unsupportedType(node); kind != "" {
		return nil, "source-profile-" + kind, nil
	}
	if !node.Credentials.HasKeys() && !validChainSSO(node) {
		return nil, "", ErrInvalidSSOConfiguration
	}
	if sso, _ := ssoType(node); len(chain.Hops) > 1 && sso && !node.Credentials.HasKeys() {
		first := chain.Hops[len(chain.Hops)-1]
		if first.RoleDurationSeconds != nil && *first.RoleDurationSeconds > time.Hour {
			return nil, "", ErrChainedRoleDuration
		}
	}
	chain.Terminal = node
	return chain, "", nil
}

func validChainSSO(node awsconfig.SharedConfig) bool {
	if node.SSOAccountID == "" || node.SSORoleName == "" {
		return false
	}
	if node.SSOSessionName == "" {
		return node.SSORegion != "" && node.SSOStartURL != ""
	}
	session := node.SSOSession
	return session != nil && session.SSORegion != "" && session.SSOStartURL != "" &&
		(node.SSORegion == "" || node.SSORegion == session.SSORegion) &&
		(node.SSOStartURL == "" || node.SSOStartURL == session.SSOStartURL)
}
