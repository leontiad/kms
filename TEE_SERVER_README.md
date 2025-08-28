# TEE Server for Phantom KMS



```bash
npm start

cargo run --example http_tee_integration
```

### Testing Individual Endpoints

```bash
# Test encryption
curl -X POST https://localhost:3000/tee/encrypt \
  -H "Content-Type: application/json" \
  -d '{"data": "SGVsbG8gV29ybGQ="}'

# Test random generation
curl -X POST https://localhost:3000/tee/random \
  -H "Content-Type: application/json" \
  -d '{"size": 16}'
```

