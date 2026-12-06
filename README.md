# Edgecase

Adversarial testing and reproducible security evidence for Gno.land smart contracts.

**Development status — local authorization milestone.** Implemented for the reviewed owner-only configuration fixtures (`gno/realms/config` and `testdata/fixtures/vulnerable-config`):
- **Authorization detector (`internal/analysis`):** Static Gno AST check for missing immediate-caller (`cur.Previous().Address()`) versus `owner` checks on `UpdateConfig` writes to `configValue`.
- **Scenario generator (`internal/scenarios`):** Deterministic `AuthorizationScenario` builder with SHA-256 snapshot digests and fail-closed validation against incomplete or mismatched analysis.
- **Local evidence runner (`internal/runner`):** Copies verified fixtures into a disposable workspace, executes `gno test` using pinned Gno `v1.8.1` with a bounded timeout, scrubbed environment, process-group cleanup, and `unshare --kill-child -Urn` network/user namespace isolation (when available), and upgrades `Potential` to `Confirmed` only on complete runtime state-change evidence.
- **Known limitations:** No filesystem jail (`FilesystemIsolated: false`; the `gno` process retains read access to `gno-src` and user-readable host paths), Linux/WSL-specific namespace/process-group isolation, and scope restricted to the reviewed local authorization fixtures. Deployed-contract scanning, wallet authentication, broad vulnerability coverage, and testnet deployment are not yet implemented.

## Problem and solution

A Gno realm can pass its ordinary tests while a different caller or sequence of calls violates a security property. A static warning leaves a developer with two questions. Under what conditions can the failure occur, and how can the developer verify that a fix works? For a deployed realm, incomplete source can make both questions harder to answer.

Edgecase is designed to stress-test Gno contracts before and after deployment. It will turn suspicious patterns into adversarial scenarios, execute those scenarios in controlled environments, and preserve verified failures as reproducible tests with actionable remediation guidance.

## Key capabilities

| Planned capability | Developer-facing result |
| --- | --- |
| Local source assessment | Analyze a local Gno package before deployment without connecting a wallet. |
| Deployed realm assessment | Supply a realm package path or realm address and receive a read-only assessment identifying the source available for review and any gaps. |
| Adversarial scenario generation | Turn a suspected weakness into a test with explicit preconditions, caller actions, and an expected security property. |
| Controlled verification | Observe whether the property holds during local execution and retain the evidence needed to repeat the test. |
| Security reporting | Review severity, classification, evidence, reproduction steps where verified, and guidance for fixing and retesting each issue. |

## How Edgecase works

1. **Establish scope.** For local input, identify the package and files under review. For a deployed target, resolve the supplied identifier on the selected network, query available contract information, and retrieve source where supported. Record missing files, unresolved dependencies, and retrieval limitations.
2. **Identify a security property.** Analyze the available Gno source for suspicious patterns and describe the behavior at risk. For example, a realm may require that only its owner can change a configuration value.
3. **Generate a scenario.** Specify the initial state, caller, action, and expected result. For the ownership example, initialize a known value, attempt a change as a non-owner, and check the stored value afterward.
4. **Verify in isolation.** Run the scenario against a local package or controlled local chain. Capture the source version, tool versions, setup, inputs, expected result, and observed result. For a deployed target, document any differences between the local setup and the observed deployment.
5. **Report and retest.** Explain the impact, assign severity and classification, and recommend a concrete fix. Include the test and reproduction steps for a confirmed finding. For an unverified concern, explain what evidence is missing.

### Finding classifications

Severity describes the assessed impact. Classification describes what the evidence establishes.

| Classification | Meaning |
| --- | --- |
| **Confirmed** | A controlled test demonstrates a vulnerability or security property violation. |
| **Potential** | Static analysis identifies a suspicious pattern that has yet to be confirmed by execution. |
| **Informational** | A security recommendation. |

## Planned architecture

| Component | Responsibility |
| --- | --- |
| Local source intake | Accept Gno package source and identify files and dependencies available for analysis. |
| Read-only deployed realm client | Retrieve available package metadata and source. Preserve their provenance and record coverage gaps. |
| Static Gno analyzer | Parse source and identify candidate findings with references to affected code. |
| Adversarial scenario generator | Translate candidate findings into test cases with explicit preconditions and assertions. |
| Local verification runner | Execute tests in isolation and capture setup, execution output, and assertion results. |
| Report builder | Assemble findings, evidence, reproduction instructions, limitations, and remediation guidance. |

## Planned technology integrations

### Adena Wallet

Adena is the intended wallet for Edgecase. Connecting it provides account and network context. Local contract security analysis will work without a wallet connection. The planned browser workflow is to detect the injected `window.adena` provider, request a connection with `AddEstablish("Edgecase")`, and retrieve the connected account with `GetAccount()`. The client will display the connected address and network, track connection state, and handle a missing extension, a rejected connection request, or a provider error.

A connected address alone does not establish an authenticated session. Wallet login is deferred until the exact Adena API for arbitrary-message signing has been verified and a message-signing and signature-verification flow can be implemented. Adena’s documented transaction-signing method is for transactions. Edgecase will request transaction approval only for operations that genuinely require a signed transaction.

### Gno.land

Gno.land is the primary blockchain and execution environment for the planned MVP.

| Integration | Planned use |
| --- | --- |
| Gno source tooling | Parse Gno packages for language-specific analysis and scenario generation. |
| Gno.land RPC | Query deployed realm and package information for targets supplied as package paths or realm addresses. Retrieve available source files where supported. |
| `gno test` | Run local package tests and reproduce findings. |
| `gnodev` | Run a controlled local Gno chain for scenarios that require chain execution. |
| `gnokey` | Perform appropriate, authorized Gno network operations for Edgecase’s own component. |
| GnoConnect metadata | Describe wallet and client compatibility. |
| Gno.land testnet | The MVP requires Edgecase to implement its own genuine Gno component, deploy it to Gno.land testnet, and verify the deployment. |

## Security and safety principles

- Keep deployed third-party realm assessment read-only. Confine adversarial transactions and state changes to controlled local environments.
- Scope each execution claim to the source, dependencies, and initial state used in the test. Disclose incomplete source and any uncertainty about correspondence with a deployment.
- Require a demonstrated property violation for confirmation. A build error, missing dependency, or runner failure leaves verification incomplete.
- Keep the MVP focused on Gno contract security testing. Wallet application features, block exploration, bounty management, and report registration are outside its scope.

## Planned MVP milestones

1. Accept local Gno packages, parse their source, and produce static findings with source references.
2. Add read-only deployed realm retrieval, target resolution, and source-coverage reporting.
3. Generate adversarial scenarios and verify them with `gno test` or, when chain behavior matters, `gnodev`.
4. Produce classified reports with severity, reproducible evidence, remediation guidance, and retest steps.
5. Integrate and verify Adena connection, account and network display, error handling, and GnoConnect compatibility metadata.
6. Implement Edgecase’s own genuine Gno component, deploy it to Gno.land testnet, and verify the deployment.
