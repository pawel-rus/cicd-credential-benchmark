package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/hashicorp/vault/sdk/plugin"
)

const secretTypeMinioSTS = "minio_sts"

type rootConfig struct {
	Endpoint  string `json:"endpoint"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
	Region    string `json:"region"`
}

type roleEntry struct {
	DurationSeconds int    `json:"duration_seconds"`
	Policy          string `json:"policy,omitempty"`
}

type assumeRoleResponse struct {
	XMLName xml.Name `xml:"AssumeRoleResponse"`
	Result  struct {
		Credentials struct {
			AccessKeyId     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"Credentials"`
	} `xml:"AssumeRoleResult"`
}

type minioSTSBackend struct {
	*framework.Backend
	httpClient *http.Client
}

func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend()
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func newBackend() *minioSTSBackend {
	b := &minioSTSBackend{
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 128,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}

	b.Backend = &framework.Backend{
		BackendType: logical.TypeLogical,
		Help:        "HashiCorp Vault Dynamic STS Secrets Engine for MinIO (AWS STS AssumeRole).",
		Secrets: []*framework.Secret{
			{
				Type: secretTypeMinioSTS,
				Fields: map[string]*framework.FieldSchema{
					"access_key":     {Type: framework.TypeString},
					"secret_key":     {Type: framework.TypeString},
					"security_token": {Type: framework.TypeString},
					"expiration":     {Type: framework.TypeString},
				},
				Revoke: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
					// Stateless STS credentials automatically expire at TTL (same semantics as AWS AssumeRole)
					return nil, nil
				},
			},
		},
		Paths: []*framework.Path{
			{
				Pattern: "config/root",
				Fields: map[string]*framework.FieldSchema{
					"endpoint": {
						Type:        framework.TypeString,
						Description: "MinIO STS endpoint URL (e.g. http://minio:9000)",
					},
					"access_key": {
						Type:        framework.TypeString,
						Description: "MinIO IAM user access key authorized for STS AssumeRole",
					},
					"secret_key": {
						Type:        framework.TypeString,
						Description: "MinIO IAM user secret key",
					},
					"region": {
						Type:        framework.TypeString,
						Default:     "us-east-1",
						Description: "AWS signing region (default: us-east-1)",
					},
				},
				Operations: map[logical.Operation]framework.OperationHandler{
					logical.CreateOperation: &framework.PathOperation{Callback: b.pathConfigWrite},
					logical.UpdateOperation: &framework.PathOperation{Callback: b.pathConfigWrite},
					logical.ReadOperation:   &framework.PathOperation{Callback: b.pathConfigRead},
				},
				ExistenceCheck: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
					entry, err := req.Storage.Get(ctx, "config/root")
					return entry != nil, err
				},
			},
			{
				Pattern: "roles/" + framework.GenericNameRegex("name"),
				Fields: map[string]*framework.FieldSchema{
					"name": {
						Type:        framework.TypeString,
						Description: "Role name",
					},
					"duration_seconds": {
						Type:        framework.TypeInt,
						Default:     900,
						Description: "STS credential TTL in seconds (MinIO minimum: 900)",
					},
					"policy": {
						Type:        framework.TypeString,
						Default:     "",
						Description: "Optional inline IAM JSON policy to scope STS session",
					},
				},
				Operations: map[logical.Operation]framework.OperationHandler{
					logical.CreateOperation: &framework.PathOperation{Callback: b.pathRoleWrite},
					logical.UpdateOperation: &framework.PathOperation{Callback: b.pathRoleWrite},
					logical.ReadOperation:   &framework.PathOperation{Callback: b.pathRoleRead},
					logical.DeleteOperation: &framework.PathOperation{Callback: b.pathRoleDelete},
				},
				ExistenceCheck: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
					entry, err := req.Storage.Get(ctx, "roles/"+d.Get("name").(string))
					return entry != nil, err
				},
			},
			{
				Pattern: "sts/" + framework.GenericNameRegex("name"),
				Fields: map[string]*framework.FieldSchema{
					"name": {
						Type:        framework.TypeString,
						Description: "Role name",
					},
					"ttl": {
						Type:        framework.TypeDurationSecond,
						Description: "Optional requested TTL in seconds (minimum 900)",
					},
				},
				Operations: map[logical.Operation]framework.OperationHandler{
					logical.ReadOperation:   &framework.PathOperation{Callback: b.pathSTSGenerate},
					logical.UpdateOperation: &framework.PathOperation{Callback: b.pathSTSGenerate},
				},
			},
		},
	}

	return b
}

func (b *minioSTSBackend) pathConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg := &rootConfig{
		Endpoint:  strings.TrimRight(d.Get("endpoint").(string), "/"),
		AccessKey: d.Get("access_key").(string),
		SecretKey: d.Get("secret_key").(string),
		Region:    d.Get("region").(string),
	}
	if cfg.Endpoint == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return logical.ErrorResponse("endpoint, access_key, and secret_key are required"), nil
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	entry, err := logical.StorageEntryJSON("config/root", cfg)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *minioSTSBackend) pathConfigRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	entry, err := req.Storage.Get(ctx, "config/root")
	if err != nil || entry == nil {
		return nil, err
	}
	var cfg rootConfig
	if err := entry.DecodeJSON(&cfg); err != nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]interface{}{
			"endpoint":   cfg.Endpoint,
			"access_key": cfg.AccessKey,
			"region":     cfg.Region,
		},
	}, nil
}

func (b *minioSTSBackend) pathRoleWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	dur := d.Get("duration_seconds").(int)
	if dur < 900 {
		dur = 900
	}
	role := &roleEntry{
		DurationSeconds: dur,
		Policy:          d.Get("policy").(string),
	}
	entry, err := logical.StorageEntryJSON("roles/"+name, role)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *minioSTSBackend) pathRoleRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	entry, err := req.Storage.Get(ctx, "roles/"+name)
	if err != nil || entry == nil {
		return nil, err
	}
	var role roleEntry
	if err := entry.DecodeJSON(&role); err != nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]interface{}{
			"duration_seconds": role.DurationSeconds,
			"policy":           role.Policy,
		},
	}, nil
}

func (b *minioSTSBackend) pathRoleDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	return nil, req.Storage.Delete(ctx, "roles/"+name)
}

func (b *minioSTSBackend) pathSTSGenerate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfgEntry, err := req.Storage.Get(ctx, "config/root")
	if err != nil {
		return nil, err
	}
	if cfgEntry == nil {
		return logical.ErrorResponse("MinIO STS root config not found (configure config/root first)"), nil
	}
	var cfg rootConfig
	if err := cfgEntry.DecodeJSON(&cfg); err != nil {
		return nil, err
	}

	name := d.Get("name").(string)
	roleEntryObj, err := req.Storage.Get(ctx, "roles/"+name)
	if err != nil {
		return nil, err
	}
	if roleEntryObj == nil {
		return logical.ErrorResponse("role %q not found", name), nil
	}
	var role roleEntry
	if err := roleEntryObj.DecodeJSON(&role); err != nil {
		return nil, err
	}

	dur := role.DurationSeconds
	if ttlRaw, ok := d.GetOk("ttl"); ok {
		if ttlInt, ok2 := ttlRaw.(int); ok2 && ttlInt >= 900 {
			dur = ttlInt
		}
	}
	if dur < 900 {
		dur = 900
	}

	creds, err := b.callMinioAssumeRole(ctx, &cfg, dur, role.Policy)
	if err != nil {
		return logical.ErrorResponse("MinIO STS AssumeRole failed: %v", err), nil
	}

	resp := b.Secret(secretTypeMinioSTS).Response(map[string]interface{}{
		"access_key":     creds.Result.Credentials.AccessKeyId,
		"secret_key":     creds.Result.Credentials.SecretAccessKey,
		"security_token": creds.Result.Credentials.SessionToken,
		"expiration":     creds.Result.Credentials.Expiration,
	}, nil)
	resp.Secret.TTL = time.Duration(dur) * time.Second
	resp.Secret.MaxTTL = time.Duration(dur) * time.Second
	return resp, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func (b *minioSTSBackend) callMinioAssumeRole(ctx context.Context, cfg *rootConfig, durationSec int, policy string) (*assumeRoleResponse, error) {
	form := url.Values{}
	form.Set("Action", "AssumeRole")
	form.Set("Version", "2011-06-15")
	form.Set("DurationSeconds", strconv.Itoa(durationSec))
	if policy != "" {
		form.Set("Policy", policy)
	}
	bodyBytes := []byte(form.Encode())

	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint URL: %w", err)
	}
	targetURL := cfg.Endpoint + "/"

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(bodyBytes)

	contentType := "application/x-www-form-urlencoded"
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		contentType, u.Host, payloadHash, amzDate)
	signedHeaders := "content-type;host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, payloadHash)

	credentialScope := fmt.Sprintf("%s/%s/sts/aws4_request", dateStamp, cfg.Region)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, credentialScope, sha256Hex([]byte(canonicalRequest)))

	kDate := hmacSHA256([]byte("AWS4"+cfg.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, cfg.Region)
	kService := hmacSHA256(kRegion, "sts")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cfg.AccessKey, credentialScope, signedHeaders, signature)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", contentType)
	httpReq.Header.Set("X-Amz-Date", amzDate)
	httpReq.Header.Set("X-Amz-Content-Sha256", payloadHash)
	httpReq.Header.Set("Authorization", authHeader)

	httpResp, err := b.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()

	respBytes, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, err
	}
	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from MinIO STS: %s", httpResp.StatusCode, string(respBytes))
	}

	var parsed assumeRoleResponse
	if err := xml.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("failed to parse STS XML: %w", err)
	}
	if parsed.Result.Credentials.AccessKeyId == "" ||
		parsed.Result.Credentials.SecretAccessKey == "" ||
		parsed.Result.Credentials.SessionToken == "" {
		return nil, fmt.Errorf("incomplete STS credentials returned by MinIO")
	}
	return &parsed, nil
}

func main() {
	apiClientMeta := &api.PluginAPIClientMeta{}
	flags := apiClientMeta.FlagSet()
	_ = flags.Parse(os.Args[1:])

	tlsConfig := apiClientMeta.GetTLSConfig()
	tlsProviderFunc := api.VaultPluginTLSProvider(tlsConfig)

	if err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: Factory,
		TLSProviderFunc:    tlsProviderFunc,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "plugin serve error: %v\n", err)
		os.Exit(1)
	}
}
