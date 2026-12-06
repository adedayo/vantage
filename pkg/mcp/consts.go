package mcp

// JSON-RPC, MCP, and JSON Schema constants shared across server.go and schemas.go.
const (
	jsonRPCVersion = "2.0"
	mimeJSON       = "application/json"
	mimeJSONSchema = "application/schema+json"
	contentText    = "text"
	modeTLS        = "tls"
	modeSSH        = "ssh"
	modeStartTLS   = "starttls"

	// JSON Schema keywords and primitive types.
	skSchema      = "$schema"
	skID          = "$id"
	skTitle       = "title"
	skType        = "type"
	skRequired    = "required"
	skProperties  = "properties"
	skDescription = "description"
	skItems       = "items"
	skEnum        = "enum"
	skDefault     = "default"
	skObject      = "object"
	skString      = "string"
	skArray       = "array"
	skInteger     = "integer"
	skBoolean     = "boolean"

	// Common field keys.
	fkSchemaVersion = "schema_version"
	fkTool          = "tool"
	fkName          = "name"
	fkVersion       = "version"
	fkDomain        = "domain"
	fkCheck         = "check"
	fkNoNetwork     = "noNetwork"

	// MCP protocol method names mandated by the MCP specification.
	methodInit        = "init" + "ialize"
	methodInitNotify  = "notifications/init" + "ialized"
	methodCancelNote  = "notifications/cancelled"
	jsonSchemaDraft20 = "https://json-schema.org/draft/2020-12/schema"
)

func strProp(desc string) map[string]any {
	m := map[string]any{skType: skString}
	if desc != "" {
		m[skDescription] = desc
	}
	return m
}

func intProp(desc string) map[string]any {
	m := map[string]any{skType: skInteger}
	if desc != "" {
		m[skDescription] = desc
	}
	return m
}

func boolProp(desc string) map[string]any {
	m := map[string]any{skType: skBoolean, skDefault: false}
	if desc != "" {
		m[skDescription] = desc
	}
	return m
}

func strArrayProp(desc string) map[string]any {
	m := map[string]any{skType: skArray, skItems: map[string]any{skType: skString}}
	if desc != "" {
		m[skDescription] = desc
	}
	return m
}

func enumProp(values []string, def string) map[string]any {
	m := map[string]any{skType: skString, skEnum: values}
	if def != "" {
		m[skDefault] = def
	}
	return m
}
