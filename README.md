# Reliable Decentralized Intrusion Detection and Verified Automated Enforcement for IoMT Networks

**INSE 6180 – Security Project, Fall 2026**  
**Authors:** Abubakar Danasabe and Bella Isimbi Mulindabigwi  
**Professor:** Prof. Nizar Bouguila  
**Concordia University**

## Project Overview

This project reproduces and extends an existing LightGBM-based intrusion detection and prevention framework for IoMT networks using blockchain and automated firewall enforcement.

Our work extends the original framework by incorporating prediction-margin-based uncertainty estimation, unseen attack evaluation, risk-aware response decisions, and hash-verified IP-specific firewall enforcement.

The experiments investigate the reliability of detection and automated response, particularly when encountering previously unseen attacks.

## Project Contributions

- Reproduction of the original intrusion detection framework.
- Prediction-margin-based uncertainty estimation.
- Unseen MQTT and reconnaissance attack evaluation.
- Three-way response policy: Allow, Monitor, and Block.
- Hash-verified automated firewall enforcement.
- Evaluation of response latency, false mitigation, threshold sensitivity, and security–safety trade-offs.

## Dataset

The experiments use the CICIoMT2024 WiFi and MQTT dataset.

Download: https://www.unb.ca/cic/datasets/

The original dataset and large processed training and testing files are excluded from this repository due to their size.

## Installation and Execution

Follow the steps below in order.

### 1. Install dependencies

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install notebook
```

### 2. Prepare the dataset

Download the dataset and update the dataset paths in the scripts and notebook.

```powershell
python dataset_add.py
```

### 3. Run the main notebook

```powershell
jupyter notebook Hybrid_model_updated.ipynb
```

The notebook contains the baseline reproduction, model training, uncertainty estimation, unseen attack experiments, response policy evaluation, and experimental analysis.

Execute the relevant cells sequentially.

### 4. Run the comparative models

```powershell
python xgboost_svm_rf.py
```

### 5. Configure the blockchain

Configure the Pure Chain RPC endpoint and your own account credentials. Deploy the smart contract and update the contract address in the relevant scripts.

The deployment script and contract ABI are provided in the repository.

### 6. Run the verified firewall agent

Open PowerShell as Administrator:

```powershell
python firewall_agent_hash_verified.py
```

Windows administrator privileges are required for firewall enforcement. Use an isolated testing environment.

### 7. Run the performance experiments

After configuring the blockchain and firewall components, the following scripts can be used for additional evaluation:

```powershell
python firewall_latency_d17.py
python end_to_end_latency_d18.py
python end_to_end_latency_d19.py
```

## Main Project Files

| File | Description |
|---|---|
| Hybrid_model_updated.ipynb | Main notebook and extension experiments |
| dataset_add.py | Dataset preparation |
| xgboost_svm_rf.py | Comparative ML models |
| smart_contract.sol | Smart contract source |
| deploy_contract.py | Contract deployment |
| firewall_agent_hash_verified.py | Verified firewall enforcement |
| real_pipeline_test.py | Integrated pipeline testing |
| results/ | Experimental results, figures and extension models |
| Final Project Presentation slide.pptx | Project presentation |

## Experimental Results

The trained models, experimental results, CSV files, and generated figures are included in the repository. Additional evaluation results are available in the `results/` directory.

## Original Work

This project builds upon the following paper:

S. K. Ghosh et al., "Decentralized Intrusion Detection and Prevention Leveraging Lightweight ML Model for Securing IoMT Networks," IEEE Internet of Things Journal, 2026.

- Paper: https://doi.org/10.1109/JIOT.2026.3707196
- Original implementation: https://github.com/Subroto43/lightgbm-blockchain-iomt-ids

We acknowledge the original authors for making their implementation available.

## License

The original MIT License is retained.
