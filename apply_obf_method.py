#input:llvm ir orig.ll
#output:llvm ir obf.ll
import os
import json
import argparse
import subprocess
import shutil
import logging
import math
from collections import defaultdict
from typing import List, Dict, Tuple
from pathlib import Path
DEFAULT_SO_PATH = "./action_space_pass/build/LLVMObfuscator.so"
OBFUSCATION_METHODS = {
    "GarbageInsertion": {
        "opt_option": "garbage-insert",
        "loop_arg": "csub_loop",
        "display": "常量替换",
        "requires": ["func_name", "key_block"]
    },
    "InstructionSubstitution": {
        "opt_option": "sub_with_inst",
        "loop_arg": "sub_loop",
        "display": "指令替换",
        "requires": ["func_name", "key_block"]
    },

    "SplitBlock": {
        "opt_option": "bbs_mean",
        "loop_arg": "rcf_loop",
        "display": "基本块分割",
        "requires": ["func_name", "key_block"]
    },

    "AddBasicBlock": {
        "opt_option": "insert-extra-bb-t",
        "loop_arg": "bcf_loop",
        "display": "虚假控制流",
        "requires": ["func_name", "key_block"]
    },

}

def apply_obfuscation(
    so_path: str, 
    input_ll: str, 
    output_ll: str, 
    method: str, 
    func_name: str = None, 
    block_name: str = None, 
    loop_count: int = 1
) -> Tuple[bool, str]:
    """应用指定的混淆方法到LLVM IR文件"""
    if method not in OBFUSCATION_METHODS:
        return False, f"未知的混淆方法: {method}"
    
    config = OBFUSCATION_METHODS[method]
    opt_option = config["opt_option"]
    loop_arg = config["loop_arg"]
    
    cmd = [
        "opt",
        "-load", so_path,
        f"-{opt_option}",
        f"-{loop_arg}", str(loop_count),
    ]
    
    # 添加必要参数
    if "func_name" in config["requires"] and func_name:
        cmd.extend(["-func_name", func_name])
    if "key_block" in config["requires"] and block_name:
        cmd.extend(["-key_block", block_name])
    
    cmd.extend([
        "-S", input_ll,
        "-o", output_ll
    ])
    
    logging.info(f"执行命令: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)
    
    if result.returncode != 0:
        error_msg = f"混淆失败 (返回码 {result.returncode}):\n{result.stderr}"
        logging.error(error_msg)
        return False, error_msg
    logging.info(f"成功应用 {config['display']}")

    return True, f"成功应用 {config['display']}"

def excute_obf(orig_ll_path:str,obf_ll_path:str,obf_method,func_name:str,key_block):

    apply_obfuscation(DEFAULT_SO_PATH, orig_ll_path, obf_ll_path,obf_method,func_name,key_block,loop_count= 1)
    return obf_ll_path

if __name__=="__main__":
    logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s')

    OBFUSCATION_OPTION = ["GarbageInsertion","InstructionSubstitution","SplitBlock","AddBasicBlock"]

    orig_ll_path="./ReinObf/input_dir/ll_orig/math/ir/prime_named.ll"
    obf_ll_path="./ReinObf/output_dir/obf_ll_temp_dir/prime_named.ll"
    for i in range(4):
        obf_method=OBFUSCATION_OPTION[i]
        func_name="test"
        key_block="bb"
        excute_obf(orig_ll_path,obf_ll_path,obf_method,func_name,key_block)
    