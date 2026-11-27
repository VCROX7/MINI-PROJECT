import logging
import sys
import contextvars

# Context variable for request correlation ID
correlation_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")


class CorrelationIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = correlation_id_ctx.get()
        return True


class SensitiveDataFilter(logging.Filter):
    """Sanitizes sensitive values such as passwords, tokens, and authorization headers from logs."""
    SENSITIVE_KEYS = ("password", "token", "secret", "authorization", "bearer", "cookie")

    def filter(self, record: logging.LogRecord) -> bool:
        msg = str(record.msg)
        for key in self.SENSITIVE_KEYS:
            if key in msg.lower():
                # Obfuscate occurrences of sensitive patterns
                import re
                msg = re.sub(rf'(?i)("{key}"\s*:\s*)"[^"]+"', r'\1"[REDACTED]"', msg)
                msg = re.sub(rf'(?i)({key}\s*=\s*)[^\s,]+', r'\1[REDACTED]', msg)
        record.msg = msg
        return True


def setup_logging(debug: bool = False) -> logging.Logger:
    level = logging.DEBUG if debug else logging.INFO

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] [%(correlation_id)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    handler.addFilter(CorrelationIdFilter())
    handler.addFilter(SensitiveDataFilter())

    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    root_logger.handlers = [handler]

    # Silence noisy loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

    logger = logging.getLogger("sentinel")
    logger.setLevel(level)
    return logger


logger = setup_logging()
