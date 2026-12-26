package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/phasehq/cli/internal/agentapi"
)

func mintingAWSConnection(config map[string]any) agentapi.Connection {
	return withProviderRules(nil, agentapi.Connection{ServiceType: "aws", Protocol: "http", ConnectionConfig: config,
		Injection: agentapi.Injection{Action: "aws_sigv4"}})
}

func signedQueryRequest(t *testing.T, host, body string) *http.Request {
	t.Helper()
	req := newAWSRequest(t, "https://"+host+"/", body)
	req.Header.Set("X-Amz-Content-Sha256", sha256Hex(body))
	service, region, _ := deriveAWSHostScope(host)
	signRequest(t, req, aws.Credentials{AccessKeyID: testExpectedAccessKeyID, SecretAccessKey: testDecoySecret}, service, region, sha256Hex(body))
	return req
}

func TestCredentialMintingBlocksAWSTokenOperationsAndRestoresBody(t *testing.T) {
	connection := mintingAWSConnection(nil)
	for _, tc := range []struct {
		host, body, operation string
	}{
		{"sts.eu-central-1.amazonaws.com", "Action=GetSessionToken&Version=2011-06-15", "sts:GetSessionToken"},
		{"sts.eu-central-1.amazonaws.com", "Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A123%3Arole%2Fx&RoleSessionName=s&Version=2011-06-15", "sts:AssumeRole"},
		{"iam.amazonaws.com", "Action=CreateAccessKey&UserName=bob&Version=2010-05-08", "iam:CreateAccessKey"},
		{"redshift.eu-central-1.amazonaws.com", "Action=GetClusterCredentials&DbUser=u&Version=2012-12-01", "redshift:GetClusterCredentials"},
	} {
		req := signedQueryRequest(t, tc.host, tc.body)
		blocked, err := CredentialMintingBlocked(req, connection)
		if err != nil || blocked == nil || blocked.Operation != tc.operation {
			t.Fatalf("%s: blocked=%#v err=%v", tc.body, blocked, err)
		}
		if !strings.Contains(blocked.Message(), tc.operation) || !strings.Contains(blocked.Message(), "mint a new credential") {
			t.Fatalf("message = %q", blocked.Message())
		}
		if req.ContentLength != int64(len(tc.body)) {
			t.Fatalf("content length changed to %d", req.ContentLength)
		}
		assertRequestBody(t, req, tc.body)
	}
}

func TestCredentialMintingAllowsOrdinaryAWSCalls(t *testing.T) {
	connection := mintingAWSConnection(nil)
	for _, tc := range []struct{ host, body string }{
		{"sts.eu-central-1.amazonaws.com", "Action=GetCallerIdentity&Version=2011-06-15"},
		{"iam.amazonaws.com", "Action=ListUsers&Version=2010-05-08"},
		{"redshift.eu-central-1.amazonaws.com", "Action=DescribeClusters&Version=2012-12-01"},
	} {
		req := signedQueryRequest(t, tc.host, tc.body)
		if blocked, err := CredentialMintingBlocked(req, connection); err != nil || blocked != nil {
			t.Fatalf("%s: blocked=%#v err=%v", tc.body, blocked, err)
		}
		assertRequestBody(t, req, tc.body)
	}
	// Services without rules never have their bodies read.
	put, err := http.NewRequest(http.MethodPut, "https://bucket.s3.eu-central-1.amazonaws.com/key", errorReader{err: errors.New("body must not be read")})
	if err != nil {
		t.Fatal(err)
	}
	put.ContentLength = 10
	put.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if blocked, err := CredentialMintingBlocked(put, connection); err != nil || blocked != nil {
		t.Fatalf("s3 put: blocked=%#v err=%v", blocked, err)
	}
}

func TestCredentialMintingResolvesTargetHeaderQueryAndPathRules(t *testing.T) {
	connection := mintingAWSConnection(nil)
	ecr, _ := http.NewRequest(http.MethodPost, "https://api.ecr.eu-central-1.amazonaws.com/", strings.NewReader("{}"))
	ecr.Header.Set("Content-Type", "application/x-amz-json-1.1")
	ecr.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken")
	if blocked, err := CredentialMintingBlocked(ecr, connection); err != nil || blocked == nil || blocked.Operation != "ecr:GetAuthorizationToken" {
		t.Fatalf("ecr target: blocked=%#v err=%v", blocked, err)
	}
	ecr.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories")
	if blocked, err := CredentialMintingBlocked(ecr, connection); err != nil || blocked != nil {
		t.Fatalf("ecr describe: blocked=%#v err=%v", blocked, err)
	}
	query, _ := http.NewRequest(http.MethodGet, "https://sts.amazonaws.com/?Action=GetFederationToken&Name=x&Version=2011-06-15", nil)
	if blocked, err := CredentialMintingBlocked(query, connection); err != nil || blocked == nil || blocked.Operation != "sts:GetFederationToken" {
		t.Fatalf("query action: blocked=%#v err=%v", blocked, err)
	}
	codeartifact, _ := http.NewRequest(http.MethodPost, "https://codeartifact.eu-central-1.amazonaws.com/v1/authorization-token?domain=d", nil)
	if blocked, err := CredentialMintingBlocked(codeartifact, connection); err != nil || blocked == nil || blocked.Operation != "codeartifact:GetAuthorizationToken" {
		t.Fatalf("codeartifact path: blocked=%#v err=%v", blocked, err)
	}

	github := withProviderRules(t, agentapi.Connection{ServiceType: "github", Protocol: "http"})
	installation, _ := http.NewRequest(http.MethodPost, "https://api.github.com/app/installations/42/access_tokens", nil)
	if blocked, err := CredentialMintingBlocked(installation, github); err != nil || blocked == nil || !strings.Contains(blocked.Operation, "installation access token") {
		t.Fatalf("github installation token: blocked=%#v err=%v", blocked, err)
	}
	issue, _ := http.NewRequest(http.MethodPost, "https://api.github.com/repos/o/r/issues", strings.NewReader("{}"))
	if blocked, err := CredentialMintingBlocked(issue, github); err != nil || blocked != nil {
		t.Fatalf("github issue: blocked=%#v err=%v", blocked, err)
	}
	// Keys that open a repository or an account, on GitHub and under a GitHub
	// Enterprise Server path prefix.
	for target, operation := range map[string]string{
		"https://api.github.com/user/keys":                                          "GitHub user SSH key",
		"https://ghe.example.test/api/v3/user/keys":                                 "GitHub user SSH key",
		"https://ghe.example.test/github/api/v3/user/keys":                          "GitHub user SSH key",
		"https://ghe.example.test/github/api/v3/repos/o/r/keys":                     "GitHub repository deploy key",
		"https://ghe.example.test/github/api/v3/app/installations/42/access_tokens": "GitHub App installation access token",
	} {
		request, _ := http.NewRequest(http.MethodPost, target, strings.NewReader("{}"))
		if blocked, err := CredentialMintingBlocked(request, github); err != nil || blocked == nil || blocked.Operation != operation {
			t.Errorf("%s: blocked=%#v err=%v, want %q", target, blocked, err, operation)
		}
	}
	postgres := withProviderRules(t, agentapi.Connection{ServiceType: "postgres", Protocol: "postgres"})
	if blocked, err := CredentialMintingBlocked(installation, postgres); err != nil || blocked != nil {
		t.Fatalf("unguarded service: blocked=%#v err=%v", blocked, err)
	}
}

// The guard is always on: nothing in a Connection's configuration exempts it.
func TestSecretGuardCannotBeDisabledAndFailsClosedWhenUninspectable(t *testing.T) {
	configured := mintingAWSConnection(map[string]any{"allowCredentialMinting": true})
	req := signedQueryRequest(t, "sts.eu-central-1.amazonaws.com", "Action=GetSessionToken&Version=2011-06-15")
	if blocked, err := CredentialMintingBlocked(req, configured); err != nil || blocked == nil || blocked.Operation != "sts:GetSessionToken" {
		t.Fatalf("a Connection setting turned the secret guard off: blocked=%#v err=%v", blocked, err)
	}
	if !strings.Contains(mustBeGuarded(t, req, configured).Message(), "cannot be requested around") {
		t.Fatal("the secret guard message no longer says it cannot be requested around")
	}
	huge, _ := http.NewRequest(http.MethodPost, "https://sts.eu-central-1.amazonaws.com/", strings.NewReader("Action=GetCallerIdentity"))
	huge.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	huge.ContentLength = maximumMintingInspectionBytes + 1
	if _, err := CredentialMintingBlocked(huge, mintingAWSConnection(nil)); !errors.Is(err, ErrMintingInspectionUnavailable) {
		t.Fatalf("oversized form body error = %v", err)
	}
	unknownLength, _ := http.NewRequest(http.MethodPost, "https://sts.eu-central-1.amazonaws.com/", strings.NewReader("Action=GetCallerIdentity"))
	unknownLength.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unknownLength.ContentLength = -1
	if _, err := CredentialMintingBlocked(unknownLength, mintingAWSConnection(nil)); !errors.Is(err, ErrMintingInspectionUnavailable) {
		t.Fatalf("unknown-length form body error = %v", err)
	}
}

func TestCredentialMintingChecksEveryOperationSelector(t *testing.T) {
	connection := mintingAWSConnection(nil)
	// Query-protocol services act on the form body; a JSON-style target header
	// naming a harmless operation must not mask the one STS will execute.
	masked := signedQueryRequest(t, "sts.eu-central-1.amazonaws.com", "Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A123%3Arole%2Fx&RoleSessionName=s&Version=2011-06-15")
	masked.Header.Set("X-Amz-Target", "AWSSecurityTokenServiceV20110615.GetCallerIdentity")
	blocked, err := CredentialMintingBlocked(masked, connection)
	if err != nil || blocked == nil || blocked.Operation != "sts:AssumeRole" {
		t.Fatalf("target-masked body: blocked=%#v err=%v", blocked, err)
	}
	body, _ := io.ReadAll(masked.Body)
	if !strings.HasPrefix(string(body), "Action=AssumeRole") {
		t.Fatalf("body was not restored after inspection: %q", body)
	}
	// A harmless query-string Action must not mask the form-body Action either.
	shadowed := signedQueryRequest(t, "iam.amazonaws.com", "Action=CreateAccessKey&UserName=bob&Version=2010-05-08")
	shadowed.URL.RawQuery = "Action=GetUser"
	if blocked, err = CredentialMintingBlocked(shadowed, connection); err != nil || blocked == nil || blocked.Operation != "iam:CreateAccessKey" {
		t.Fatalf("query-shadowed body: blocked=%#v err=%v", blocked, err)
	}
	// And the reverse: a harmless body with a minting query Action.
	reverse := signedQueryRequest(t, "sts.amazonaws.com", "Action=GetCallerIdentity&Version=2011-06-15")
	reverse.URL.RawQuery = "Action=GetSessionToken"
	if blocked, err = CredentialMintingBlocked(reverse, connection); err != nil || blocked == nil || blocked.Operation != "sts:GetSessionToken" {
		t.Fatalf("minting query with harmless body: blocked=%#v err=%v", blocked, err)
	}
	harmless := signedQueryRequest(t, "sts.amazonaws.com", "Action=GetCallerIdentity&Version=2011-06-15")
	harmless.Header.Set("X-Amz-Target", "AWSSecurityTokenServiceV20110615.GetCallerIdentity")
	if blocked, err = CredentialMintingBlocked(harmless, connection); err != nil || blocked != nil {
		t.Fatalf("consistent harmless selectors: blocked=%#v err=%v", blocked, err)
	}
}

func TestCredentialMintingBlocksECRPublicAuthorizationTokens(t *testing.T) {
	connection := mintingAWSConnection(nil)
	req, _ := http.NewRequest(http.MethodPost, "https://api.ecr-public.us-east-1.amazonaws.com/", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "SpencerFrontendService.GetAuthorizationToken")
	if blocked, err := CredentialMintingBlocked(req, connection); err != nil || blocked == nil || blocked.Operation != "ecr-public:GetAuthorizationToken" {
		t.Fatalf("ecr-public token: blocked=%#v err=%v", blocked, err)
	}
	req.Header.Set("X-Amz-Target", "SpencerFrontendService.DescribeRepositories")
	if blocked, err := CredentialMintingBlocked(req, connection); err != nil || blocked != nil {
		t.Fatalf("ecr-public describe: blocked=%#v err=%v", blocked, err)
	}
}

func TestCredentialMintingFailsClosedOnAmbiguousTargetAndOddBodies(t *testing.T) {
	connection := mintingAWSConnection(nil)
	duplicate, _ := http.NewRequest(http.MethodPost, "https://api.ecr.eu-central-1.amazonaws.com/", strings.NewReader("{}"))
	duplicate.Header.Set("Content-Type", "application/x-amz-json-1.1")
	duplicate.Header.Add("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories")
	duplicate.Header.Add("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken")
	if blocked, err := CredentialMintingBlocked(duplicate, connection); !errors.Is(err, ErrMintingInspectionUnavailable) || blocked != nil {
		t.Fatalf("duplicate target: blocked=%#v err=%v", blocked, err)
	}
	for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded,"} {
		body := "Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A123%3Arole%2Fx&RoleSessionName=s&Version=2011-06-15"
		req, _ := http.NewRequest(http.MethodPost, "https://sts.amazonaws.com/", strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		blocked, err := CredentialMintingBlocked(req, connection)
		if err != nil || blocked == nil || blocked.Operation != "sts:AssumeRole" {
			t.Fatalf("content type %q: blocked=%#v err=%v", contentType, blocked, err)
		}
		restored, _ := io.ReadAll(req.Body)
		if string(restored) != body {
			t.Fatalf("content type %q: body not restored: %q", contentType, restored)
		}
	}
	large := strings.Repeat("x", int(maximumMintingInspectionBytes)+1)
	jsonBody, _ := http.NewRequest(http.MethodPost, "https://api.ecr.eu-central-1.amazonaws.com/", strings.NewReader(`{"layerPartBlob":"`+large+`"}`))
	jsonBody.Header.Set("Content-Type", "application/x-amz-json-1.1")
	jsonBody.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.UploadLayerPart")
	if blocked, err := CredentialMintingBlocked(jsonBody, connection); err != nil || blocked != nil {
		t.Fatalf("large JSON-protocol body must not be inspected: blocked=%#v err=%v", blocked, err)
	}
	unknownLength, _ := http.NewRequest(http.MethodPost, "https://sts.amazonaws.com/", strings.NewReader("Action=GetSessionToken"))
	unknownLength.ContentLength = -1
	if _, err := CredentialMintingBlocked(unknownLength, connection); !errors.Is(err, ErrMintingInspectionUnavailable) {
		t.Fatalf("unknown-length body without a content type: err=%v", err)
	}
}

func TestCredentialMintingPathRulesStayWithinTheirService(t *testing.T) {
	connection := mintingAWSConnection(nil)
	// An S3 multipart upload whose object key is the CodeArtifact token path.
	upload := signedQueryRequest(t, "examplebucket.s3.us-east-1.amazonaws.com", "")
	upload.URL.Path = "/v1/authorization-token"
	upload.URL.RawQuery = "uploads"
	if blocked, err := CredentialMintingBlocked(upload, connection); err != nil || blocked != nil {
		t.Fatalf("S3 upload under the CodeArtifact path: blocked=%#v err=%v", blocked, err)
	}
	token, _ := http.NewRequest(http.MethodPost, "https://codeartifact.us-east-1.amazonaws.com/v1/authorization-token?domain=d", nil)
	if blocked, err := CredentialMintingBlocked(token, connection); err != nil || blocked == nil || blocked.Operation != "codeartifact:GetAuthorizationToken" {
		t.Fatalf("CodeArtifact token: blocked=%#v err=%v", blocked, err)
	}
	unknown, _ := http.NewRequest(http.MethodPost, "https://vpce-0abc.example.internal/v1/authorization-token?domain=d", nil)
	if blocked, err := CredentialMintingBlocked(unknown, connection); err != nil || blocked == nil {
		t.Fatalf("an unidentifiable service must still be blocked: blocked=%#v err=%v", blocked, err)
	}
}

func TestCredentialMintingBlocksKeyPairDatabaseAndSessionCredentials(t *testing.T) {
	connection := mintingAWSConnection(nil)
	decoy := aws.Credentials{AccessKeyID: testExpectedAccessKeyID, SecretAccessKey: testDecoySecret}
	signedJSON := func(host, service, target string) *http.Request {
		req := newAWSRequest(t, "https://"+host+"/", "{}")
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", target)
		signRequest(t, req, decoy, service, "us-east-1", sha256Hex("{}"))
		return req
	}
	signedGet := func(rawURL, service string) *http.Request {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		signRequest(t, req, decoy, service, "us-east-1", emptyPayloadSHA256)
		return req
	}
	const zonal = "https://bucket--use1-az4--x-s3.s3express-use1-az4.us-east-1.amazonaws.com"
	for _, tc := range []struct {
		req       *http.Request
		operation string
	}{
		{signedQueryRequest(t, "ec2.us-east-1.amazonaws.com", "Action=CreateKeyPair&KeyName=k&Version=2016-11-15"), "ec2:CreateKeyPair"},
		{signedJSON("redshift-serverless.us-east-1.amazonaws.com", "redshift-serverless", "RedshiftServerless.GetCredentials"), "redshift-serverless:GetCredentials"},
		{signedJSON("lightsail.us-east-1.amazonaws.com", "lightsail", "Lightsail_20161128.GetInstanceAccessDetails"), "lightsail:GetInstanceAccessDetails"},
		{signedJSON("lightsail.us-east-1.amazonaws.com", "lightsail", "Lightsail_20161128.CreateBucketAccessKey"), "lightsail:CreateBucketAccessKey"},
		{signedGet(zonal+"/?session", "s3express"), "s3express:CreateSession"},
	} {
		blocked, err := CredentialMintingBlocked(tc.req, connection)
		if err != nil || blocked == nil || blocked.Operation != tc.operation {
			t.Fatalf("%s: blocked=%#v err=%v", tc.operation, blocked, err)
		}
	}
	for name, req := range map[string]*http.Request{
		"ec2 describe":      signedQueryRequest(t, "ec2.us-east-1.amazonaws.com", "Action=DescribeInstances&Version=2016-11-15"),
		"lightsail list":    signedJSON("lightsail.us-east-1.amazonaws.com", "lightsail", "Lightsail_20161128.GetInstances"),
		"s3express list":    signedGet(zonal+"/?list-type=2", "s3express"),
		"s3 general bucket": signedGet("https://bucket.s3.us-east-1.amazonaws.com/?session", "s3"),
	} {
		if blocked, err := CredentialMintingBlocked(req, connection); err != nil || blocked != nil {
			t.Fatalf("%s: blocked=%#v err=%v", name, blocked, err)
		}
	}
}

func mustBeGuarded(t *testing.T, req *http.Request, connection agentapi.Connection) *CredentialMintingBlock {
	t.Helper()
	block, err := CredentialMintingBlocked(req, connection)
	if err != nil || block == nil {
		t.Fatalf("expected the secret guard to stop the call: block=%#v err=%v", block, err)
	}
	return block
}

func TestCredentialMintingPathRulesReadAnEncodedSlashAsPartOfItsSegment(t *testing.T) {
	var guard agentapi.SecretGuard
	if err := json.Unmarshal([]byte(`{"paths":[{"method":"POST","pattern":"/api/v4/projects/*/access_tokens","operation":"gitlab:CreateProjectAccessToken"}]}`), &guard); err != nil {
		t.Fatal(err)
	}
	connection := agentapi.Connection{SecretGuard: &guard}
	tests := []struct {
		target  string
		blocked bool
	}{
		{"https://gitlab.example/api/v4/projects/42/access_tokens", true},
		{"https://gitlab.example/api/v4/projects/group%2Fproject/access_tokens", true},
		{"https://gitlab.example/api/v4/projects/group%2fsub%2Fproject/access_tokens/", true},
		{"https://gitlab.example/api/v4/projects/group%2Fproject/issues", false},
		{"https://gitlab.example/api/v4/projects/group/project/access_tokens", false},
	}
	for _, test := range tests {
		request, err := http.NewRequest(http.MethodPost, test.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		blocked, err := CredentialMintingBlocked(request, connection)
		if err != nil || (blocked != nil) != test.blocked {
			t.Errorf("%s: blocked=%#v err=%v, want blocked=%t", test.target, blocked, err, test.blocked)
		}
	}
}

// A guard path also matches the ".json" spelling of it, and nothing more.
func TestGuardPathsMatchTheJSONSpelling(t *testing.T) {
	var guard agentapi.SecretGuard
	if err := json.Unmarshal([]byte(`{"paths":[{"method":"POST","pattern":"/api/v4/projects/*/access_tokens","operation":"gitlab:CreateProjectAccessToken"}]}`), &guard); err != nil {
		t.Fatal(err)
	}
	connection := agentapi.Connection{SecretGuard: &guard}
	for target, blocked := range map[string]bool{
		"https://gitlab.example/api/v4/projects/42/access_tokens":       true,
		"https://gitlab.example/api/v4/projects/42/access_tokens.json":  true,
		"https://gitlab.example/api/v4/projects/42/access_tokens.JSON":  true,
		"https://gitlab.example/api/v4/projects/42/access_tokens.json/": true,
		"https://gitlab.example/api/v4/projects/42/access_tokens.xml":   false,
		"https://gitlab.example/api/v4/projects/42/access_tokensjson":   false,
		"https://gitlab.example/api/v4/projects/42/issues.json":         false,
	} {
		request, err := http.NewRequest(http.MethodPost, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		block, err := CredentialMintingBlocked(request, connection)
		if err != nil || (block != nil) != blocked {
			t.Errorf("%s: blocked=%#v err=%v, want blocked=%t", target, block, err, blocked)
		}
	}
	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"/a/*", "/a/.json", true}, // "*" already matches the segment ".json"
		{"/a", "/.json", false},
		{"/a", "/a/.json", false},
		{"/a.json", "/a.json", true},
		{"/a.json", "/a.json.json", true},
		{"/a", "/a.json.json", false},
	} {
		if got := loosePathMatchWithin(tc.pattern, tc.path, false); got != tc.want {
			t.Errorf("loosePathMatchWithin(%q, %q, false) = %t, want %t", tc.pattern, tc.path, got, tc.want)
		}
	}
}

// A query-protocol service that also speaks a JSON protocol is not read as a
// form under that protocol's content type, and a REST call of one that also
// serves a REST API is not taken for a query-protocol call.
func TestSecretGuardReadsDualAndMixedServicesByTheirProtocol(t *testing.T) {
	var guard agentapi.SecretGuard
	if err := json.Unmarshal([]byte(`{"operations":{"sqs":["DeleteQueue"],"ses":["DeleteIdentity"]}}`), &guard); err != nil || guard.Unsupported() {
		t.Fatalf("guard = %+v err=%v", guard, err)
	}
	connection := agentapi.Connection{ServiceType: "aws", Protocol: "http", Injection: agentapi.Injection{Action: "aws_sigv4"}, SecretGuard: &guard}
	large := strings.Repeat("m", int(maximumMintingInspectionBytes)+1)
	for name, test := range map[string]struct {
		request   *http.Request
		operation string
	}{
		"a large JSON-protocol body": {awsCall(t, "POST", "https://sqs.us-east-1.amazonaws.com/", "sqs", "application/x-amz-json-1.0",
			`{"MessageBody":"`+large+`&Action=DeleteQueue&"}`, map[string]string{"X-Amz-Target": "AmazonSQS.SendMessage"}), ""},
		"a form body under plain JSON": {awsCall(t, "POST", "https://sqs.us-east-1.amazonaws.com/", "sqs", "application/json",
			"Action=DeleteQueue&QueueUrl=q", map[string]string{"X-Amz-Target": "AmazonSQS.ListQueues"}), "sqs:DeleteQueue"},
		"a REST call":                {awsCall(t, "POST", "https://email.us-east-1.amazonaws.com/v2/email/outbound-emails", "ses", "application/json", `{"Content":{}}`, nil), ""},
		"an action call at the root": {awsCall(t, "POST", "https://email.us-east-1.amazonaws.com/", "ses", "application/json", "Action=DeleteIdentity&Identity=x", nil), "ses:DeleteIdentity"},
	} {
		blocked, err := CredentialMintingBlocked(test.request, connection)
		if err != nil || (blocked == nil) != (test.operation == "") || (blocked != nil && blocked.Operation != test.operation) {
			t.Errorf("%s: blocked=%v err=%v, want %q", name, blocked, err, test.operation)
		}
	}
}
