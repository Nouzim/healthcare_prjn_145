#!/usr/bin/env python
"""
Entry point to run the healthcare platform application.
Usage: python run.py
"""

import sys
import os
from backend.app import app

if __name__ == "__main__":
    # Run the Flask development server
    debug_mode = os.getenv("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode, host="0.0.0.0", port=5000)
