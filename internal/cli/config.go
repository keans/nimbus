package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/ilyakaznacheev/cleanenv"
	"gopkg.in/yaml.v3"
)

// FileConfig is the optional --config file (ADR-0023). Its keys are the
// flag names; a value applies when neither the flag nor its NIMBUS_*
// variable is set. Secrets are not accepted: use the *-file flags.
type FileConfig struct {
	LogLevel  string       `yaml:"log-level"`
	LogFormat string       `yaml:"log-format"`
	Server    ServerConfig `yaml:"server"` // for the commands tagged config:"server" in CLI
	Agent     AgentConfig  `yaml:"agent"`  // for the commands tagged config:"agent" in CLI
}

// ServerConfig mirrors the flags of 'nimbus server'. Strings whose empty
// value turns something off are pointers, so that an empty value in the
// file is not mistaken for a missing key.
type ServerConfig struct {
	Listen        string   `yaml:"listen"`
	URL           string   `yaml:"url"`
	CIDR          string   `yaml:"cidr"`
	CIDR6         string   `yaml:"cidr6"`
	DB            string   `yaml:"db"`
	TLSCert       string   `yaml:"tls-cert"`
	TLSKey        string   `yaml:"tls-key"`
	ACMEDomain    []string `yaml:"acme-domain"`
	ACMEEmail     string   `yaml:"acme-email"`
	PollTimeout   string   `yaml:"poll-timeout"`
	OfflineAfter  string   `yaml:"offline-after"`
	RemoveAfter   string   `yaml:"remove-after"`
	STUNListen    *string  `yaml:"stun-listen"`
	NoRelay       bool     `yaml:"no-relay"`
	DNSDomain     *string  `yaml:"dns-domain"`
	MaxConns      int      `yaml:"max-conns"`
	MaxConnsPerIP *int     `yaml:"max-conns-per-ip"`
	RelayMbps     int      `yaml:"relay-mbps"`
	InsecureHTTP  bool     `yaml:"insecure-http"`
	AdminSocket   *string  `yaml:"admin-socket"`
	EndpointAllow []string `yaml:"endpoint-allow"`
	TrustedProxy  []string `yaml:"trusted-proxy"`
	Downloads     string   `yaml:"downloads"`
	NoDownloads   bool     `yaml:"no-downloads"`
	MetricsListen string   `yaml:"metrics-listen"`
	AuditLog      string   `yaml:"audit-log"`
}

// AgentConfig mirrors the flags of 'nimbus up', without the secrets.
type AgentConfig struct {
	JoinFile          string   `yaml:"join-file"`
	Server            string   `yaml:"server"`
	ServerFingerprint string   `yaml:"server-fingerprint"`
	AuthKeyFile       string   `yaml:"auth-key-file"`
	InsecureHTTP      bool     `yaml:"insecure-http"`
	StateDir          string   `yaml:"state-dir"`
	Hostname          string   `yaml:"hostname"`
	Endpoint          string   `yaml:"endpoint"`
	Interface         string   `yaml:"interface"`
	ListenPort        int      `yaml:"listen-port"`
	MTU               int      `yaml:"mtu"`
	StatusGroup       string   `yaml:"status-group"`
	OperatorGroup     string   `yaml:"operator-group"`
	StatusSocket      string   `yaml:"status-socket"`
	AdvertiseExit     *bool    `yaml:"advertise-exit"`
	AdvertiseRoutes   []string `yaml:"advertise-routes"`
	ExitNode          string   `yaml:"exit-node"`
	ExitDNSRequired   *bool    `yaml:"exit-dns-required"`
	ExitNodeRequired  *bool    `yaml:"exit-node-required"`
	DNS               *bool    `yaml:"dns"`
	MetricsListen     string   `yaml:"metrics-listen"`
}

// ConfigPath finds --config in args, or else NIMBUS_CONFIG. It runs before
// kong, because the file must be read before kong resolves the flags.
func ConfigPath(args []string) string {
	for i, a := range args {
		if a == "--" {
			break
		}
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			return v
		}
		if a == "--config" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return os.Getenv("NIMBUS_CONFIG")
}

// LoadConfig reads a YAML config file with cleanenv and returns a kong
// resolver for it. Unknown keys are errors, so typos do not go unnoticed.
func LoadConfig(path string) (kong.Resolver, error) {
	switch filepath.Ext(path) {
	case ".yaml", ".yml":
	default:
		return nil, fmt.Errorf("config %s: only YAML (.yaml, .yml) is supported", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var fc FileConfig
	if strings.TrimSpace(string(raw)) == "" {
		return fc.resolver(), nil
	}
	strict := yaml.NewDecoder(strings.NewReader(string(raw)))
	strict.KnownFields(true)
	if err := strict.Decode(&FileConfig{}); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if err := cleanenv.ReadConfig(path, &fc); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return fc.resolver(), nil
}

// values flattens the config into section -> flag name -> value, keeping
// only the keys that are set: non-empty, or a pointer that is not nil.
func (fc FileConfig) values() map[string]map[string]string {
	out := map[string]map[string]string{"": {}, "server": {}, "agent": {}}
	collect := func(section string, v reflect.Value) {
		for i := range v.NumField() {
			f := v.Type().Field(i)
			name := f.Tag.Get("yaml")
			var s string
			set := false
			switch x := v.Field(i).Interface().(type) {
			case string:
				s = x
			case *string:
				if x != nil {
					s, set = *x, true
				}
			case int:
				if x != 0 {
					s = strconv.Itoa(x)
				}
			case *int:
				if x != nil {
					s, set = strconv.Itoa(*x), true
				}
			case bool:
				if x {
					s = "true"
				}
			case *bool:
				if x != nil {
					s = strconv.FormatBool(*x)
				}
			case []string:
				s = strings.Join(x, ",")
			default:
				continue // a section
			}
			if s != "" || set {
				out[section][name] = s
			}
		}
	}
	collect("", reflect.ValueOf(fc))
	collect("server", reflect.ValueOf(fc.Server))
	collect("agent", reflect.ValueOf(fc.Agent))
	return out
}

func (fc FileConfig) resolver() kong.Resolver {
	vals := fc.values()
	return kong.ResolverFunc(func(_ *kong.Context, parent *kong.Path, flag *kong.Flag) (any, error) {
		// NIMBUS_* variables win over the file, as kong already applied them.
		for _, e := range flag.Envs {
			if _, ok := os.LookupEnv(e); ok {
				return nil, nil
			}
		}
		section := ""
		if parent.Command != nil {
			top := parent.Command
			for top.Parent != nil && top.Parent.Type == kong.CommandNode {
				top = top.Parent
			}
			section = top.Tag.Get("config")
		}
		if v, ok := vals[section][flag.Name]; ok {
			return v, nil
		}
		return nil, nil
	})
}
