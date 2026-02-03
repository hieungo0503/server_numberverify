"""
AFS Backend Main Application Module.

Flask application factory with blueprints, middleware, and health checks.
"""

import logging
from logging.handlers import RotatingFileHandler
import os

from flask import Flask, jsonify
from flask_cors import CORS

from config import get_config
from db import db, init_db


def create_app(config_name: str = None):
    """
    Application factory for creating Flask instances.
    
    Args:
        config_name: Configuration name ('development', 'production', 'testing').
                     Defaults to FLASK_ENV environment variable.
    
    Returns:
        Configured Flask application instance.
    """
    app = Flask(__name__)
    
    # Load configuration
    config_class = get_config() if config_name is None else None
    if config_name:
        from config import config_by_name
        config_class = config_by_name.get(config_name, get_config())
    
    app.config.from_object(config_class)
    
    # Configure logging
    configure_logging(app)
    
    # Initialize extensions
    init_extensions(app)
    
    # Register blueprints
    register_blueprints(app)
    
    # Register error handlers
    register_error_handlers(app)
    
    # Register health check
    register_health_check(app)
    
    app.logger.info(f"AFS Backend initialized in {os.getenv('FLASK_ENV', 'development')} mode")
    
    return app


def configure_logging(app):
    """Configure application logging."""
    if not app.debug:
        # Create logs directory if it doesn't exist
        if not os.path.exists('logs'):
            os.makedirs('logs')
        
        # File handler with rotation
        file_handler = RotatingFileHandler(
            'logs/afs_backend.log',
            maxBytes=10240000,  # 10MB
            backupCount=10
        )
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'
        ))
        file_handler.setLevel(logging.INFO)
        app.logger.addHandler(file_handler)
    
    # Set log level
    app.logger.setLevel(logging.DEBUG if app.debug else logging.INFO)


def init_extensions(app):
    """Initialize Flask extensions."""
    # Initialize SQLAlchemy
    init_db(app)
    
    # Initialize CORS
    CORS(app, resources={
        r"/*": {
            "origins": "*",  # Configure appropriately for production
            "methods": ["GET", "POST", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"]
        }
    })


def register_blueprints(app):
    """Register application blueprints."""
    from routes.auth import auth_bp
    
    # Register auth blueprint at root
    app.register_blueprint(auth_bp)
    
    app.logger.debug("Blueprints registered successfully")


def register_error_handlers(app):
    """Register global error handlers."""
    
    @app.errorhandler(400)
    def bad_request(error):
        return jsonify({
            'error': 'bad_request',
            'message': str(error.description) if hasattr(error, 'description') else 'Bad request'
        }), 400
    
    @app.errorhandler(401)
    def unauthorized(error):
        return jsonify({
            'error': 'unauthorized',
            'message': 'Authentication required'
        }), 401
    
    @app.errorhandler(403)
    def forbidden(error):
        return jsonify({
            'error': 'forbidden',
            'message': 'Access denied'
        }), 403
    
    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            'error': 'not_found',
            'message': 'Resource not found'
        }), 404
    
    @app.errorhandler(405)
    def method_not_allowed(error):
        return jsonify({
            'error': 'method_not_allowed',
            'message': 'HTTP method not allowed'
        }), 405
    
    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        app.logger.error(f"Internal server error: {error}")
        return jsonify({
            'error': 'internal_error',
            'message': 'An unexpected error occurred'
        }), 500
    
    @app.errorhandler(503)
    def service_unavailable(error):
        return jsonify({
            'error': 'service_unavailable',
            'message': 'Service temporarily unavailable'
        }), 503


def register_health_check(app):
    """Register health check endpoint."""
    
    @app.route('/health', methods=['GET'])
    def health():
        """
        Health check endpoint for load balancers and monitoring.
        
        Returns:
            JSON with service status and optional diagnostics.
        """
        health_status = {
            'status': 'healthy',
            'service': 'AFS Backend',
            'version': '1.0.0'
        }
        
        # Check database connectivity
        try:
            db.session.execute(db.text('SELECT 1'))
            health_status['database'] = 'connected'
        except Exception as e:
            health_status['status'] = 'degraded'
            health_status['database'] = 'disconnected'
            app.logger.warning(f"Database health check failed: {e}")
        
        status_code = 200 if health_status['status'] == 'healthy' else 503
        return jsonify(health_status), status_code


# Create application instance for direct running
app = create_app()


if __name__ == '__main__':
    # Run development server
    app.run(
        host='0.0.0.0',
        port=int(os.getenv('PORT', 5000)),
        debug=True
    )
