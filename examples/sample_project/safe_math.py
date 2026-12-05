"""
Clean utility module with absolutely no secrets or credentials.
Used to ensure zero false positives during testing.
"""

import math


def calculate_hypotenuse(a: float, b: float) -> float:
    """Return the Euclidean norm of a 2D vector."""
    return math.sqrt(a * a + b * b)


def factorial(n: int) -> int:
    """Compute standard factorial recursively."""
    if n <= 1:
        return 1
    return n * factorial(n - 1)


if __name__ == "__main__":
    print(f"Hypotenuse: {calculate_hypotenuse(3.0, 4.0)}")
