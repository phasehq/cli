package agentapi

// The kinds of login the Console tells apart, named as a config's principal
// type names them: a proxy and a command then say the same of one login.
const (
	IdentityUser           = "user"
	IdentityServiceAccount = "service_account"
	IdentityAgent          = "agent"
)

// IdentityKind is the kind of login a token of this type is, or "" for a
// type that has none.
func (t TokenType) IdentityKind() string {
	switch t {
	case TokenAgent:
		return IdentityAgent
	case TokenUser:
		return IdentityUser
	case TokenServiceAccount:
		return IdentityServiceAccount
	}
	return ""
}

// Host is the Console this client talks to: its scheme, host and port.
func (c *Client) Host() string {
	console := *c.baseURL
	console.Path, console.RawPath, console.RawQuery, console.Fragment = "", "", "", ""
	return console.String()
}
