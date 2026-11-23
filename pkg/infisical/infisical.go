package infisical

import (
	"context"
	"fmt"
	"log"
	"os"

	infisical "github.com/infisical/go-sdk"
)

type InfisicalClient interface {
	Connect()
}

// cfg reads an Infisical setting, accepting BOTH the dotted spelling
// (`INFISICAL.ENV`, the flow-platform convention) and the underscored one
// (`INFISICAL_ENV`).
//
// This matters in Kubernetes: a ConfigMap mounted with `envFrom` has every key
// validated as a C_IDENTIFIER, and kubelet **silently skips** any key containing a
// dot — recording only an `InvalidVariableNames` event. So `INFISICAL.ENV` in a
// ConfigMap never reaches the process, and the service starts up looking healthy
// while loading no secrets at all.
//
// Accepting both means the deployed ConfigMap can use the valid underscored keys
// while existing dotted `.env` files and local setups keep working unchanged.
func cfg(name string) string {
	if v := os.Getenv("INFISICAL." + name); v != "" {
		return v
	}
	return os.Getenv("INFISICAL_" + name)
}

type infisicalClient struct {
	client infisical.InfisicalClientInterface
}

// exit stops the process; a variable so tests can observe it.
var exit = func(msg string) { log.Fatal(msg) }

// report records the outcome of one startup step. It logs success only when the step succeeded, and says
// plainly when it did not. A failure is not fatal by default, because a local run without Infisical must
// still start, but with INFISICAL_REQUIRED=true it stops the process: a deployment that cannot log in then
// crash-loops where everyone can see it, instead of starting "healthy" with no secrets and missing features
// (no Shield keys, no admin list, no Openfort key).
func report(step string, err error) bool {
	if err == nil {
		log.Printf("infisical: %s: ok", step)
		return true
	}
	log.Printf("infisical: %s FAILED: %v", step, err)
	if v := cfg("REQUIRED"); v == "true" || v == "1" {
		exit(fmt.Sprintf("infisical: %s failed and INFISICAL_REQUIRED is set, not starting without secrets", step))
	}
	return false
}

func (i *infisicalClient) Connect() {
	i.client = infisical.NewInfisicalClient(context.Background(), infisical.Config{
		SiteUrl:          cfg("SITE_URL"),
		AutoTokenRefresh: true,
	})

	_, err := i.client.Auth().UniversalAuthLogin("", "")
	if !report("universal-auth login", err) {
		log.Println("infisical: no secrets will be loaded; check INFISICAL_SITE_URL, INFISICAL_UNIVERSAL_AUTH_CLIENT_ID and INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET")
	}

	// Load service-specific secrets from INFISICAL.SECRET_PATH env var
	secretPath := cfg("SECRET_PATH")
	if secretPath == "" {
		log.Println("infisical: SECRET_PATH not set (INFISICAL.SECRET_PATH / INFISICAL_SECRET_PATH), skipping service-specific secrets")
	} else {
		_, err = i.client.Secrets().List(infisical.ListSecretsOptions{
			ProjectID:          cfg("PROJECT"),
			Environment:        cfg("ENV"),
			SecretPath:         secretPath,
			AttachToProcessEnv: true,
		})
		report("load secrets from "+secretPath, err)
	}

	// Load root-level secrets
	_, err = i.client.Secrets().List(infisical.ListSecretsOptions{
		ProjectID:          cfg("PROJECT"),
		Environment:        cfg("ENV"),
		SecretPath:         "/",
		AttachToProcessEnv: true,
	})
	report("load secrets from /", err)
}

// NewInfisical creates an InfisicalClient.
// The service-specific secret path is read from the INFISICAL.SECRET_PATH env var.
func NewInfisical() InfisicalClient {
	return &infisicalClient{}
}
