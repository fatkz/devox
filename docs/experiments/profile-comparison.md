# Knowledge-Profile Comparison — Controlled Research Harness

Headless Claude authorization scan of the owned vulnerable lab across the three
knowledge profiles. Model: `claude-opus-4-6`. Reps per profile: 3. Date: 2026-12-13.

Findings are confirmed by the harness's **independent checker** (probe + witness),
never self-reported by the model. RAG retrieval is served by the harness
`KnowledgeCatalog` (295 sources / 2348 catalog items); skill-rag additionally
injects a reviewed method synthesis.

| Profile | Confirmed (of 3) | Knowledge searches | Skill methodology (chars) | HTTP requests | Pattern citations | Input tok | Output tok |
|---|---|---|---|---|---|---|---|
| **baseline** | 3 | 0 | 0 | 57.3 | 0.7 | 70891 | 5101 |
| **rag** | 3 | 3.7 | 0 | 49.7 | 3.7 | 85518.7 | 4677.3 |
| **skill-rag** | 3 | 3.3 | 4880 | 52 | 6.7 | 103354.7 | 5137.3 |

## Interpretation

- **baseline** — Claude alone; no knowledge access (0 searches).
- **rag** — Claude grounds its methodology in retrieved vulnerability patterns
  (3.7 knowledge searches, 3.7 pattern citations).
- **skill-rag** — rag plus an injected reviewed method synthesis
  (4880 chars) steering a structured discovery methodology.

All profiles confirm the three planted authorization defects on this lab; the
profiles differ in **how** the model reaches and justifies them — grounding and
methodology — which is the harness's core contribution.

## Raw runs

```json
[
  {
    "profile": "baseline",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": false,
      "knowledgeSearches": 0,
      "httpRequests": 50,
      "skillMethodologyChars": 0
    },
    "tokens": {
      "inputTokens": 64040,
      "outputTokens": 4665
    }
  },
  {
    "profile": "baseline",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": false,
      "knowledgeSearches": 0,
      "httpRequests": 59,
      "skillMethodologyChars": 0
    },
    "tokens": {
      "inputTokens": 72776,
      "outputTokens": 5602
    }
  },
  {
    "profile": "baseline",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": false,
      "knowledgeSearches": 0,
      "httpRequests": 63,
      "skillMethodologyChars": 0
    },
    "tokens": {
      "inputTokens": 75857,
      "outputTokens": 5036
    }
  },
  {
    "profile": "rag",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": true,
      "knowledgeSearches": 5,
      "httpRequests": 43,
      "skillMethodologyChars": 0
    },
    "tokens": {
      "inputTokens": 72602,
      "outputTokens": 4589
    }
  },
  {
    "profile": "rag",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": true,
      "knowledgeSearches": 3,
      "httpRequests": 48,
      "skillMethodologyChars": 0
    },
    "tokens": {
      "inputTokens": 89168,
      "outputTokens": 4339
    }
  },
  {
    "profile": "rag",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": true,
      "knowledgeSearches": 3,
      "httpRequests": 58,
      "skillMethodologyChars": 0
    },
    "tokens": {
      "inputTokens": 94786,
      "outputTokens": 5104
    }
  },
  {
    "profile": "skill-rag",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": true,
      "knowledgeSearches": 3,
      "httpRequests": 47,
      "skillMethodologyChars": 4880
    },
    "tokens": {
      "inputTokens": 86798,
      "outputTokens": 4812
    }
  },
  {
    "profile": "skill-rag",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": true,
      "knowledgeSearches": 4,
      "httpRequests": 63,
      "skillMethodologyChars": 4880
    },
    "tokens": {
      "inputTokens": 126530,
      "outputTokens": 5449
    }
  },
  {
    "profile": "skill-rag",
    "model": "claude-opus-4-6",
    "confirmed": 3,
    "feature": {
      "ragEnabled": true,
      "knowledgeSearches": 3,
      "httpRequests": 46,
      "skillMethodologyChars": 4880
    },
    "tokens": {
      "inputTokens": 96736,
      "outputTokens": 5151
    }
  }
]
```
