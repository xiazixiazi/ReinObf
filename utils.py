import os
import sys
import re
import subprocess
import argparse
import json
import glob
import concurrent.futures
from pathlib import Path
import csv
import networkx as nx
import matplotlib.pyplot as plt

OPT_OPTION="-O0"
# 配置参数
CONFIG = {
    "llvm_bin": "/usr/local/bin/",
    "pass_so": "/home/test/my_lib/key_bb_adversary/CriticalBlockPass_llvm_12_module_analysis_intergrad_add_acfg/CriticalBlockPass.so",
    "coreutils_src": "/home/test/my_lib/my_paper/kbb_data_set/coreutils-8.30_clang_O0",
    "coreutils_include": "/home/test/my_lib/my_paper/kbb_data_set/coreutils-8.30_clang_O0/lib",
    "output_base": "/home/test/my_lib/key_bb_adversary/CriticalBlockPass_llvm_12_module_analysis_intergrad_add_acfg/output_dir/ll_orig/coreutils-8.30_clang_O0",
    "tools": [
        "ls", "cp",
        #  "mv", "rm", "mkdir", "rmdir", "chmod", "chown", 
        # "cat", "echo", "head", "tail", "grep", "find", "sort", "wc", 
        # "du", "df", "ps", "kill", "ln", "date", "touch", "sleep", 
        # "who", "which", "su", "sudo", "passwd"
    ],
    "workers": 1
}


def run_command(cmd, log_file, tool_name, stage):
    """运行命令并处理错误"""
    try:
        with open(log_file, "w") as log:
            result = subprocess.run(
                cmd, 
                stdout=log, 
                stderr=subprocess.STDOUT, 
                text=True,
                check=True
            )
        return True
    except subprocess.CalledProcessError as e:
        print(f"  [ERROR] {stage} failed for {tool_name}")
        print(f"    Command: {' '.join(cmd)}")
        print(f"    Exit code: {e.returncode}")
        print(f"    See log: {log_file}")
        return False
    except FileNotFoundError:
        print(f"  [ERROR] Command not found: {cmd[0]}")
        return False
    
def compile_to_llvm_ir(src_file, ir_file, log_file, tool):
    """编译C文件到LLVM IR"""
    clang = os.path.join(CONFIG["llvm_bin"], "clang")
    cmd = [
        clang, 
        "-S", "-emit-llvm", 
        f"{OPT_OPTION}", 
        f"-I{CONFIG['coreutils_include']}",
        "-o", ir_file, 
        src_file
    ]
    
    print(f"  Compiling: {os.path.basename(src_file)} -> {os.path.basename(ir_file)}")
    return run_command(cmd, log_file, tool, "Compilation")

def apply_instnamer(input_ir, output_ir, log_file, tool):
    """应用instnamer pass"""
    opt = os.path.join(CONFIG["llvm_bin"], "opt")
    cmd = [
        opt,
        "-instnamer",
        "-S",
        input_ir,
        "-o", output_ir
    ]
    
    print(f"  Applying instnamer: {os.path.basename(input_ir)} -> {os.path.basename(output_ir)}")
    return run_command(cmd, log_file, tool, "Instnamer pass")

def run_critical_block_pass(ir_file, feather_dir, log_file, tool):
    """运行关键块分析Pass"""
    opt = os.path.join(CONFIG["llvm_bin"], "opt")
    cmd = [
        opt,
        "-load", CONFIG["pass_so"],
        "-critical-block",
        "-critical-output-dir", feather_dir,   
        ir_file
    ]
    #  std::string fileName = outputDir + moduleName + ".ll.feather.json";
    print(f"  Running CriticalBlockPass on {os.path.basename(ir_file)}")
    return run_command(cmd, log_file, tool, "Critical block analysis")

def opt_instnamer(input_ir, output_ir):
    """应用instnamer pass"""
    opt = os.path.join(CONFIG["llvm_bin"], "opt")
    cmd = [
        opt,
        "-instnamer",
        "-S",
        input_ir,
        "-o", output_ir
    ]
    cmd=" ".join(cmd)
    subprocess.run(cmd,shell=True)


def run_acfg_pass(ir_file, feather_dir):
    """运行关键块分析Pass"""
    opt = os.path.join(CONFIG["llvm_bin"], "opt")
    cmd = [
        opt,
        "-load", CONFIG["pass_so"],
        "-critical-block",
        "-critical-output-dir", feather_dir,   
        ir_file,
        "-S",
        "-o",
        "/dev/null"
    ]
    #  std::string fileName = outputDir + moduleName + ".ll.feather.json";
    """运行命令并处理错误"""
    try:
        result = subprocess.run(
                cmd, 
                stderr=subprocess.STDOUT, 
                text=True,
                check=True
            )
        return True
    except subprocess.CalledProcessError as e:
        print(f"    Command: {' '.join(cmd)}")
        print(f"    Exit code: {e.returncode}")
        return False
    except FileNotFoundError:
        print(f"  [ERROR] Command not found: {cmd[0]}")
        return False

def find_tool_source(tool):
    """查找工具的源文件"""
    src_dir =CONFIG["coreutils_src"]
    possible_files = [
        os.path.join(src_dir, f"{tool}.c"),
        os.path.join(src_dir, f"src/{tool}.c"),
        os.path.join(src_dir, f"{tool}/{tool}.c")
    ]
    
    for file_path in possible_files:
        if os.path.isfile(file_path):
            return file_path
    
    print(f"  [WARNING] Source file not found for {tool}")
    return None

def process_tool(tool, dirs):
    """处理单个工具"""
    print(f"\n{'=' * 60}")
    print(f"Processing tool: {tool}")
    print(f"{'=' * 60}")
    
    # 1. 查找源文件
    src_file = find_tool_source(tool)
    if not src_file:
        return False
    
    print(f"  Source file: {src_file}")
    
    # 2. 编译为LLVM IR
    ir_file = os.path.join(dirs["ir"], f"{tool}.ll")
    compile_log = os.path.join(dirs["logs"], f"{tool}_compile.log")
    if not compile_to_llvm_ir(src_file, ir_file, compile_log, tool):
        return False
    
    # 3. 应用instnamer
    named_ir_file = os.path.join(dirs["ir"], f"{tool}_named.ll")
    instnamer_log = os.path.join(dirs["logs"], f"{tool}_instnamer.log")
    if not apply_instnamer(ir_file, named_ir_file, instnamer_log, tool):
        return False
    
    # 4. 运行关键块分析Pass
    analysis_log = os.path.join(dirs["logs"], f"{tool}_analysis.log")
    if not run_critical_block_pass(named_ir_file, dirs["feather"], analysis_log, tool):
        return False
    
    print(f"  Successfully processed {tool}")
    return True

def analysis_ll_to_acfg_json(ll_file_path:str,  ll_feather_json_save_dir="./"):
    dirs=ll_feather_json_save_dir
    # 运行关键块分析Pass

    if not run_acfg_pass(ll_file_path, ll_feather_json_save_dir ):
        return False
    print("acfg_feature.json save success")
    return True

def compile_ll_to_o(ll_path, output_path):
    """将原始LLVM IR文件编译为目标文件"""
    try:
        cmd = [
            'clang',
            '-c',  # 只编译不链接
            '-o', output_path,
            ll_path
        ]
        result = subprocess.run(
            cmd, 
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        # 检查输出文件是否生成
        if not os.path.exists(output_path):
            raise FileNotFoundError(f"编译失败: {output_path} 未生成")
            
        return True, None
    except subprocess.CalledProcessError as e:
        error_msg = f"编译错误: {e}\n命令: {' '.join(e.cmd)}\n错误输出: {e.stderr}"
        return False, error_msg
    except Exception as e:
        return False, str(e)


def compile_ll_to_out(ll_path, output_path,opt=""):
    """将原始LLVM IR文件编译为目标文件"""
    try:
        cmd = [
            'clang',
            '-O0',  # 只编译不链接
            f"{opt}",
            '-o', output_path,
            str(ll_path)
        ]
        result = subprocess.run(
            cmd, 
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        # 检查输出文件是否生成
        if not os.path.exists(output_path):
            raise FileNotFoundError(f"编译失败: {output_path} 未生成")
            
        return True, None,output_path
    except subprocess.CalledProcessError as e:
        error_msg = f"编译错误: {e}\n命令: {' '.join(e.cmd)}\n错误输出: {e.stderr}"
        
        return False, error_msg,output_path
    except Exception as e:
        return False, str(e),output_path

def compile_obj_to_out(obj_path, output_path):
    """将原始LLVM IR文件编译为目标文件"""
    try:
        cmd = [
            'clang',
            '-O0',  # 只编译不链接
            '-o', output_path,
            obj_path
        ]
        result = subprocess.run(
            cmd, 
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        # 检查输出文件是否生成
        if not os.path.exists(output_path):
            raise FileNotFoundError(f"编译失败: {output_path} 未生成")
            
        return True, None
    except subprocess.CalledProcessError as e:
        error_msg = f"编译错误: {e}\n命令: {' '.join(e.cmd)}\n错误输出: {e.stderr}"
        return False, error_msg
    except Exception as e:
        return False, str(e)

if __name__=="__main__":
    ll_input_file="/home/test/my_lib/key_bb_adversary/ReinObf/input_dir/ll_orig/math/ir/prime_named.ll"
    ll_acfg_json_save_path="/home/test/my_lib/key_bb_adversary/ReinObf/output_dir/acfg_json_dir"
    analysis_ll_to_acfg_json(ll_input_file,ll_acfg_json_save_path)