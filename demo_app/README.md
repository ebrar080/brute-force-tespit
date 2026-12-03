# Local AuthShield login demo

The demo binds only to `127.0.0.1:5001` and sends each login result to the local AuthShield ingestion endpoint. It uses the configured AuthShield integration key only from the environment; no API key is stored in source files.

1. Start AuthShield with `python run.py`.
2. In the SOC Integrations page, create a demo application and copy its API key once.
3. In PowerShell, configure demo-only credentials and the API key for the current shell:

   ```powershell
   $env:DEMO_USERNAME = "demo-user"
   $env:DEMO_PASSWORD = "Choose-a-local-demo-password"
   $env:AUTHSHIELD_API_KEY = "paste-the-demo-application-key"
   $env:AUTHSHIELD_ENDPOINT = "http://127.0.0.1:5000/api/v1/events/login"
   ```

4. In a second terminal in the project root, run `python -m demo_app` and open `http://127.0.0.1:5001`.
5. Submit wrong passwords repeatedly, then the configured demo password. Each attempt is sent as a real HTTP POST with a unique event ID. Failed and successful results appear in AuthShield after delivery.

The demo refuses non-loopback AuthShield endpoint hosts and does not follow redirects. Do not use real account credentials. The user name and password are process environment values, and the integration API key is never rendered or logged by the demo.
