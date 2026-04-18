#!/bin/bash
# Setup OAuth for Endpoint Central Cloud
# Run this once to initialize OAuth tokens

set -e

echo "========================================="
echo "Endpoint Central OAuth Setup"
echo "========================================="
echo ""

# Load .env
if [ -f .env ]; then
    source <(grep -v '^#' .env | sed 's/^/export /')
else
    echo "Error: .env file not found"
    exit 1
fi

# Check required variables
if [ -z "$ENDPOINT_CENTRAL_CLIENT_ID" ] || [ -z "$ENDPOINT_CENTRAL_CLIENT_SECRET" ]; then
    echo "Error: ENDPOINT_CENTRAL_CLIENT_ID and CLIENT_SECRET must be set in .env"
    exit 1
fi

if [ -z "$PROXY_INTERNAL_TOKEN" ]; then
    echo "Error: PROXY_INTERNAL_TOKEN must be set in .env"
    exit 1
fi

echo "Client ID: $ENDPOINT_CENTRAL_CLIENT_ID"
echo ""
echo "========================================="
echo "Step 1: Get Authorization Code"
echo "========================================="
echo ""
echo "1. Go to: https://api-console.zoho.com"
echo "2. Select your Self Client"
echo "3. Click on the 'Generate Code' tab"
echo "4. Enter these scopes (comma-separated):"
echo "   DesktopCentralCloud.Common.READ,DesktopCentralCloud.SOM.READ,DesktopCentralCloud.Inventory.READ,DesktopCentralCloud.PatchMgmt.READ"
echo "5. Set time duration: 10 minutes"
echo "6. Click 'Generate'"
echo "7. Copy the authorization code"
echo ""
read -p "Enter the authorization code: " AUTH_CODE

if [ -z "$AUTH_CODE" ]; then
    echo "Error: No authorization code provided"
    exit 1
fi

echo ""
echo "========================================="
echo "Step 2: Exchange Code for Tokens"
echo "========================================="
echo ""

# Call the OAuth setup endpoint
RESPONSE=$(curl -s -X POST "http://localhost:9000/v1/endpoint-central/oauth/setup" \
  -H "X-Internal-Token: $PROXY_INTERNAL_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"authorization_code\": \"$AUTH_CODE\"}")

echo "Response: $RESPONSE"
echo ""

# Check if successful
if echo "$RESPONSE" | grep -q '"success": *true'; then
    echo "========================================="
    echo "✓ OAuth Setup Complete!"
    echo "========================================="
    echo ""
    echo "Tokens have been stored in ~/.evaa_ec_oauth_tokens.json"
    echo "These will automatically refresh when needed."
    echo ""
    echo "You can now test the connection:"
    echo "  curl -X POST http://localhost:9000/v1/endpoint-central/auth/test \\"
    echo "    -H \"X-Internal-Token: $PROXY_INTERNAL_TOKEN\""
    echo ""
else
    echo "========================================="
    echo "✗ OAuth Setup Failed"
    echo "========================================="
    echo ""
    echo "Please check:"
    echo "- Authorization code is correct and not expired (10 min validity)"
    echo "- Client ID and Client Secret in .env are correct"
    echo "- Proxy API is running on port 9000"
    echo ""
    exit 1
fi
