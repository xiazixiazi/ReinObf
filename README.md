The reinforcement learning model is trained using ReinObf_trainer.py, while ReinObf_eval.py applies the trained model to perform code obfuscation.

Function control flow graph (CFG) basic block statistics are extracted via an LLVM pass located in the extract_statistics_feature_pass/ directory.

Attribute Control Flow Graphs (ACFGs) are generated using json2acfg_data.py in the ACFG_analysis/ folder.

The four obfuscation techniques that constitute the action space are implemented as LLVM passes in the action_space_pass/ directory.

The BCSD/ directory contains interfaces required for the binary code similarity detection (BCSD) models used in our experiments. Please note that the actual BCSD model environments must be set up locally according to the respective GitHub repositories of the detection models.