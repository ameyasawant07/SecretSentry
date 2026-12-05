/**
 * Payment processing and notification service (Synthetic test file)
 */

// Synthetic Authentication Bearer Token for notifications
const AUTH_TOKEN = "tok_9a8b7c6d5e4f3g2h1j0k_mNqP7rStUvWx";

// Synthetic Stripe Test Key
const STRIPE_TEST_KEY = "sk_test_51ABCDefgh1234567890abcdefghijklmnopqrstuvwxyz";

// Placeholder dummy - should be ignored by SecretSentry
const DUMMY_GATEWAY_KEY = "dummy_secret_key_123";

function processPayment(amount) {
  console.log(`Processing synthetic payment of $${amount}`);
}

module.exports = { processPayment };
