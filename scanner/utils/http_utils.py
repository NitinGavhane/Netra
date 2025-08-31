"""
HTTP Utilities - Custom HTTP client with session management
"""

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

def create_session(config: dict) -> requests.Session:
    """Create a requests session with custom configuration"""
    session = requests.Session()
    
    # Configure retry strategy
    retry_strategy = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
    )
    
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    
    # Set default headers
    session.headers.update({
        'User-Agent': config['general']['user_agent']
    })
    
    return session

def make_request(session: requests.Session, url: str, method: str = "GET", 
                 **kwargs) -> requests.Response:
    """Make an HTTP request with error handling"""
    try:
        response = session.request(method, url, **kwargs)
        response.raise_for_status()
        return response
    except requests.RequestException as e:
        raise Exception(f"HTTP request failed: {e}")