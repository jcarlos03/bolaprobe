"""Run the demo API: python -m demo --mode vulnerable"""

import argparse

import uvicorn

from demo.api import create_app


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m demo", description="Demo shop API")
    parser.add_argument("--mode", choices=["vulnerable", "fixed"], required=True)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    # Loopback only: an API that is insecure on purpose must not be reachable from the network.
    app = create_app(vulnerable=args.mode == "vulnerable")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
