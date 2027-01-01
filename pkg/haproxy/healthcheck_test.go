package haproxy

import (
	"testing"
)

func TestHAProxyHealthcheck(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddHealthcheck, c.GetHealthcheck, c.UpdateHealthcheck, c.DeleteHealthcheck,
		&Healthcheck{Name: "ogo-test-hc", Description: "created", Type: "http", Interval: "5s", SSL: "nopref",
			HttpMethod: "get", HttpUri: "/health", HttpVersion: "http11", HttpHost: "app.example.com",
			HttpExpressionEnabled: "1", HttpExpression: "status", HttpNegate: "0", HttpValue: "200",
			TcpEnabled: "0", TcpMatchType: "string", TcpNegate: "0", MysqlPost41: "0"},
		&Healthcheck{Name: "ogo-test-hc2", Type: "tcp", Interval: "10s", SSL: "sslsni", SSLSNI: "app.example.com", CheckPort: "8443",
			HttpMethod: "options", HttpUri: "/", HttpVersion: "http10", HttpHost: "localhost",
			HttpExpressionEnabled: "0", HttpNegate: "0", TcpEnabled: "1", TcpSendValue: "PING",
			TcpMatchType: "rstring", TcpNegate: "1", TcpMatchValue: "^PONG", AgentPort: "9999",
			MysqlUser: "ogo", MysqlPost41: "1", PgsqlUser: "ogo", SmtpDomain: "example.com", EsmtpDomain: "example.com"},
	)
}
