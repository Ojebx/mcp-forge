export type ParamLocation = "path" | "query" | "header";

export type ParamStyle =
  | "form" | "spaceDelimited" | "pipeDelimited" | "deepObject"   // query
  | "matrix" | "label" | "simple"                                // path
  | "simple-header";                                              // header

export interface ToolParam {
  name: string;
  in: ParamLocation;
  required: boolean;
  schema: unknown;
  description?: string;
  style?: ParamStyle;
  explode?: boolean;
  allowReserved?: boolean;
}

export interface OAuth2Flow {
  kind: "authorizationCode" | "clientCredentials" | "password" | "implicit";
  authorizationUrl?: string;
  tokenUrl?: string;
  refreshUrl?: string;
  scopes: string[];
}

export interface SecurityScheme {
  id: string;
  type: "apiKey" | "http" | "oauth2" | "openIdConnect";
  scheme?: string;
  in?: "header" | "query" | "cookie";
  name?: string;
  envVar: string;
  oauth2Flows?: OAuth2Flow[];
}

export interface WebhookSpec {
  name: string;
  method: string;
  path: string;
  description: string;
  payloadSchema?: unknown;
}

export interface MockOpts {
  enabled: boolean;
}

export type PaginationKind = "link" | "cursor" | "page" | "offset" | "since" | "none";

export interface PaginationInfo {
  kind: PaginationKind;
  // For cursor: the query param holding the next-page token (e.g. "cursor", "starting_after").
  // For page/offset: the query param to increment (e.g. "page", "offset").
  // For since: the query param holding the last-seen id (e.g. "since", "since_id").
  inputParam?: string;
  // For cursor / since: the JSON path in the response body to read the next value from
  // (e.g. "next_cursor" or "next.url"). Best-effort heuristic.
  outputField?: string;
}

export type BodyContentType =
  | "application/json"
  | "multipart/form-data"
  | "application/x-www-form-urlencoded"
  | "application/octet-stream"
  | "text/plain"
  | "application/xml"
  | "other";

export interface Operation {
  toolName: string;
  description: string;
  method: string;
  path: string;
  tags: string[];
  pathParams: ToolParam[];
  queryParams: ToolParam[];
  headerParams: ToolParam[];
  bodySchema?: unknown;
  bodyRequired: boolean;
  bodyContentType?: BodyContentType;
  outputSchema?: unknown;
  outputContentType?: string;
  security: string[];
  pagination?: PaginationInfo;
}

export interface Spec {
  title: string;
  version: string;
  description: string;
  baseUrl: string;
  baseUrlOverridable: boolean;
  operations: Operation[];
  securitySchemes: SecurityScheme[];
  defaultSecurity: string[];
  webhooks: WebhookSpec[];
}

export interface FilterOpts {
  tags?: string[];
  include?: string[];
  exclude?: string[];
  methods?: string[];
  limit?: number;
}

export interface GenerateOpts {
  baseUrl?: string;
  transport?: "stdio" | "http";
  port?: number;
  metaRouting?: boolean;
  emitDocker?: boolean;
  emitClaudeConfig?: boolean;
  emitTest?: boolean;
  emitMock?: boolean;
}
