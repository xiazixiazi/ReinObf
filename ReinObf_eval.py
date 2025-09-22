import torch
import torch_geometric.nn as geom_nn
from pathlib import Path
import json
import os
import argparse
from datetime import datetime
from utils import analysis_ll_to_acfg_json, compile_ll_to_out
from ACFG_analysis.json2acfg_data import load_function_data
from apply_obf_method import excute_obf
from size_runtime_cost import measure_overhead
from ReinObf_trainer import ObfuscationEnv, ReinObfAgent

# 设置路径
DEFAULT_OUTPUT_DIR_SUBFIX = "output_dir_use_model"
# TEMP_OUTPUT_DIR = "/home/test/my_lib/key_bb_adversary/ReinObf/temp_output_dir_use_model"

def apply_trained_agent(model_path, ll_orig_file_path, target_function, model_name, 
                        output_dir=None, sim_threshold=0.3, max_steps=20):
    """
    应用训练好的强化学习模型进行混淆
    
    参数:
        model_path: 训练好的模型路径
        ll_orig_file_path: 原始LLVM IR文件路径
        target_function: 目标函数名
        model_name: 使用的相似度模型('bindiff', 'jtrans', 'clap'等)
        output_dir: 输出目录(默认为模型路径所在目录)
        sim_threshold: 目标相似度阈值
        max_steps: 最大混淆步数
    """
    # 创建输出目录
    orig_file_name = Path(ll_orig_file_path).name
    if output_dir is None:
        output_dir = Path(model_path).parent/DEFAULT_OUTPUT_DIR_SUBFIX
    else:
        output_dir = Path(output_dir)
    
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # 创建混淆过程记录文件
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    result_file = output_dir / f"obfuscation_results_{orig_file_name}_{target_function}_{timestamp}.json"
    
    # 初始化环境
    apis = None  # 使用真实API
    env = ObfuscationEnv(
        ll_orig_file_path, 
        target_function, 
        model_name, 
        apis=apis, 
        max_steps=max_steps, 
        sim_threshold=sim_threshold
    )
    
    # 加载智能体
    agent = ReinObfAgent()
    agent.load_state_dict(torch.load(model_path))
    agent.eval()  # 设置为评估模式
    
    # 重置环境
    state = env.reset()
    env.current_ll_file = env.original_ll_file
    
    # 准备结果记录
    results = {
        "original_ll_file": env.original_ll_file,
        "target_function": target_function,
        "similarity_model": model_name,
        "sim_threshold": sim_threshold,
        "max_steps": max_steps,
        "steps": [],
        "final_similarity": 1.0,
        "final_size_overhead": 0.0,
        "final_time_overhead": 0.0,
        "success": False
    }
    
    # 混淆过程
    for step in range(max_steps):
        # 选择动作(使用贪心策略)
        (node_idx, op_idx), _, _ = agent.select_action(state)

        # 获取基本块和方法名
        method_names = ["GarbageInsertion", "InstructionSubstitution", 
                        "SplitBlock", "AddBasicBlock"]
        method_name = method_names[op_idx]
        basic_block_name = state.block_names[node_idx]
        
        # 执行动作
        next_state, reward, done, sim = env.step((node_idx, op_idx), state)
        
        # 记录步骤结果
        step_result = {
            "step": step + 1,
            "basic_block": basic_block_name,
            "method": method_name,
            "similarity": float(sim),
            "size_overhead": float(env.cumulative_size_increase),
            "time_overhead": float(env.cumulative_time_increase),
            "reward": float(reward),
            "done": bool(done),
            "obfuscated_ll_file": str(env.current_ll_file)
        }
        results["steps"].append(step_result)
        
        # 保存当前混淆后的文件
        step_file_name = f"step_{step+1}_{method_name}_{basic_block_name}.ll"
        step_file_path = output_dir / step_file_name
        os.system(f"cp {env.current_ll_file} {step_file_path}")
        step_result["obfuscated_ll_file"] = str(step_file_path)
        
        print(f"Step {step+1}: Applied {method_name} to {basic_block_name}")
        print(f"  Similarity: {sim:.4f}, Size overhead: {env.cumulative_size_increase:.4f}, " +
              f"Time overhead: {env.cumulative_time_increase:.4f}")
        
        # 检查是否完成
        if done:
            print(f"Success! Reached similarity threshold after {step+1} steps.")
            results["success"] = True
            break
        
        state = next_state
    
    # 记录最终结果
    results["final_similarity"] = float(sim)
    results["final_size_overhead"] = float(env.cumulative_size_increase)
    results["final_time_overhead"] = float(env.cumulative_time_increase)
    
    # 保存最终混淆文件
    final_file_name = f"final_obfuscated_{orig_file_name}"
    final_ll_path = output_dir / final_file_name
    os.system(f"cp {env.current_ll_file} {final_ll_path}")
    results["final_obfuscated_file"] = str(final_ll_path)
    
    # 保存结果
    with open(result_file, "w") as f:
        json.dump(results, f, indent=2)
    
    print(f"Obfuscation completed. Results saved to {result_file}")
    print(f"Final similarity: {sim:.4f}, Size overhead: {env.cumulative_size_increase:.4f}, " +
          f"Time overhead: {env.cumulative_time_increase:.4f}")
    
    return results

if __name__ == "__main__":
    # 创建命令行参数解析器
    parser = argparse.ArgumentParser(description="应用训练好的强化学习模型进行混淆")
    
    # 添加必需参数
    parser.add_argument("--model_path", type=str, required=True,
                       help="训练好的模型路径")
    parser.add_argument("--ll_file", type=str, required=True,
                       help="原始LLVM IR文件路径")
    parser.add_argument("--target_func", type=str, required=True,
                       help="目标函数名")
    
    # 添加可选参数
    parser.add_argument("--model_name", type=str, default="clap",
                       choices=["bindiff", "jtrans", "clap", "gemini"],
                       help="使用的相似度模型 (默认: clap)")
    parser.add_argument("--output_dir", type=str, default=None,
                       help="输出目录 (默认为模型路径所在目录/output_dir_use_model)")
    parser.add_argument("--sim_threshold", type=float, default=0.3,
                       help="目标相似度阈值 (默认: 0.3)")
    parser.add_argument("--max_steps", type=int, default=15,
                       help="最大混淆步数 (默认: 15)")
    
    # 解析参数
    args = parser.parse_args()
    
    # 应用训练好的模型
    results = apply_trained_agent(
        model_path=args.model_path,
        ll_orig_file_path=args.ll_file,
        target_function=args.target_func,
        model_name=args.model_name,
        output_dir=args.output_dir,
        sim_threshold=args.sim_threshold,
        max_steps=args.max_steps
    )