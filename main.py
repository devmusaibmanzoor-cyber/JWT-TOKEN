from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import json
import base64
from datetime import datetime
import os

class handler(BaseHTTPRequestHandler):
    
    def do_GET(self):
        try:
            query = urlparse(self.path).query
            params = parse_qs(query)
            token = params.get('token', [None])[0]
            pretty = params.get('pretty', ['true'])[0].lower() == 'true'
            
            if not token:
                return self.send_xanaf_response({
                    'error': 'Token parameter is required',
                    'usage': {
                        'method': 'GET',
                        'endpoint': '/?token=YOUR_JWT_TOKEN',
                        'example': '/?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
                    }
                }, 400, pretty)
            
            result = self.decode_jwt(token)
            return self.send_xanaf_response(result, 200, pretty)
            
        except Exception as e:
            return self.send_xanaf_response({
                'error': str(e),
                'type': type(e).__name__
            }, 400, pretty)
    
    def do_POST(self):
        try:
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length) if content_length > 0 else b''
            
            # Try JSON first
            try:
                data = json.loads(post_data.decode('utf-8'))
                token = data.get('token')
                pretty = data.get('pretty', True)
            except:
                # Try form data
                params = parse_qs(post_data.decode('utf-8'))
                token = params.get('token', [None])[0]
                pretty = True
            
            if not token:
                return self.send_xanaf_response({
                    'error': 'Token parameter is required',
                    'usage': {
                        'method': 'POST',
                        'json_format': {'token': 'YOUR_JWT_TOKEN', 'pretty': True},
                        'form_format': 'token=YOUR_JWT_TOKEN'
                    }
                }, 400, pretty)
            
            result = self.decode_jwt(token)
            return self.send_xanaf_response(result, 200, pretty)
            
        except Exception as e:
            return self.send_xanaf_response({
                'error': str(e),
                'type': type(e).__name__
            }, 400, True)
    
    def decode_jwt(self, token):
        parts = token.split('.')
        
        result = {
            'token_preview': token[:50] + '...' if len(token) > 50 else token,
            'valid_format': len(parts) == 3,
            'parts_count': len(parts)
        }
        
        def decode_base64(data, part_name):
            try:
                padding = 4 - (len(data) % 4)
                if padding != 4:
                    data += '=' * padding
                
                decoded = base64.urlsafe_b64decode(data)
                
                try:
                    return json.loads(decoded.decode('utf-8'))
                except:
                    return {'raw': decoded.decode('utf-8', errors='ignore')}
                    
            except Exception as e:
                return {'error': f'Failed to decode {part_name}', 'raw': data}
        
        # Decode parts
        if len(parts) >= 1 and parts[0]:
            result['header'] = decode_base64(parts[0], 'header')
        
        if len(parts) >= 2 and parts[1]:
            payload = decode_base64(parts[1], 'payload')
            result['payload'] = payload
            
            # Human readable timestamps
            if isinstance(payload, dict):
                result['timestamps'] = {}
                timestamp_fields = ['exp', 'iat', 'nbf', 'auth_time', 'lock_region_time']
                
                for field in timestamp_fields:
                    if field in payload and isinstance(payload[field], (int, float)):
                        try:
                            dt = datetime.utcfromtimestamp(payload[field])
                            result['timestamps'][f'{field}_human'] = dt.strftime('%Y-%m-%d %H:%M:%S UTC')
                        except:
                            pass
                
                # Validate
                result['validation'] = self.validate_token(payload)
        
        if len(parts) == 3 and parts[2]:
            result['signature'] = {
                'present': True,
                'algorithm': result.get('header', {}).get('alg', 'unknown')
            }
        
        return result
    
    def validate_token(self, payload):
        now = datetime.utcnow().timestamp()
        validation = {'status': 'valid', 'messages': []}
        
        if 'exp' in payload and payload['exp'] < now:
            validation['status'] = 'expired'
            validation['messages'].append('Token has expired')
        
        if 'nbf' in payload and payload['nbf'] > now:
            validation['status'] = 'not_yet_valid'
            validation['messages'].append('Token is not yet valid')
        
        return validation
    
    def send_xanaf_response(self, data, status_code=200, pretty=True):
        # Add XANAF LEGACY branding
        response_data = {
            'xanaf_legacy': {
                'api': 'XANAF LEGACY JWT Decoder',
                'version': '2.0.0',
                'timestamp': datetime.utcnow().isoformat() + 'Z',
                'status': 'success' if status_code == 200 else 'error',
                'powered_by': 'XANAF LEGACY',
                'website': 'https://xanaflegacy.com'
            },
            'data': data
        }
        
        self.send_response(status_code)
        self.send_header('Content-type', 'application/json')
        self.send_header('X-Powered-By', 'XANAF LEGACY')
        self.send_header('X-API-Version', '2.0.0')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.end_headers()
        
        if pretty:
            response = json.dumps(response_data, indent=2, ensure_ascii=False)
        else:
            response = json.dumps(response_data, ensure_ascii=False)
        
        self.wfile.write(response.encode('utf-8'))
    
    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header('X-Powered-By', 'XANAF LEGACY')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()