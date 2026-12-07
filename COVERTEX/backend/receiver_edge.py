"""Restricted receiver endpoint for Tailscale Serve; never exposes local inbox/settings."""
from fastapi import FastAPI
from main import identity, receive, receive_image_api

app = FastAPI(title='COVERTEX receiver edge')
app.add_api_route('/api/identity', identity, methods=['GET'])
app.add_api_route('/api/receive', receive, methods=['POST'])
app.add_api_route('/api/receive-image', receive_image_api, methods=['POST'])
