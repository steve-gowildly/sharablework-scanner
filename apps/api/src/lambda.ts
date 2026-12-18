import { handle } from 'hono/aws-lambda';
import { createScannerApp } from './app.ts';

/** AWS Lambda Function URL / API Gateway HTTP API handler. */
export const handler = handle(createScannerApp());
