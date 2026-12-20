#!/usr/bin/env node
// Starts the KERBIQ MCP server on stdio. Configure with KERBIQ_API_KEY (free key: https://kerbiq.eu/en/api-key/).
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createServer, VERSION } from '../server.js';

if (process.argv.includes('--version')) { console.log(VERSION); process.exit(0); }
const server = createServer();
await server.connect(new StdioServerTransport());
if (!process.env.KERBIQ_API_KEY) console.error('kerbiq-mcp: KERBIQ_API_KEY is not set. Verifying works, stamping needs a key: https://kerbiq.eu/en/api-key/');
