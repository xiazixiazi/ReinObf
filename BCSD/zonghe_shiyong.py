from pathlib import Path
import torch
import torch.nn as nn
import torch_geometric.nn as geom_nn
import numpy as np
import random
import matplotlib.pyplot as plt
import networkx as nx
from torch_geometric.data import Data
import time
import json

from utils import compile_ll_to_o,compile_obj_to_out,compile_ll_to_out,analysis_ll_to_acfg_json,opt_instnamer
from json2acfg_data import load_function_data
from apply_obf_method import excute_obf
from use_reinobf2 import ReinObfAgent
# from test_reinobf2 import ReinObfAgent
import sys
sys.path.append("/home/test/my_lib/key_bb_adversary_dataset/bindiff_model")
from zonghe_jicheng import get_bin_sim_with_simbol_by_functionname

from binary_sim_obj_dir import process_objects

from sim_caculate_file import calculate_similarity_by_func_name

OUTPUT_DIR="/home/test/my_lib/key_bb_adversary/ReinObf/output_dir"
TEMP_OUTPUT_DIR="/home/test/my_lib/key_bb_adversary/ReinObf/temp_output_dir"
MODEL_PATH="/home/test/my_lib/key_bb_adversary_dataset/ReinObf/reinobf_agent.pth"
SIM_YUZHI=0.3

# 加载模型
agent = ReinObfAgent()
agent.load_state_dict(torch.load(MODEL_PATH))
agent.eval()
print(f"Loaded model from {MODEL_PATH}")


def sim_by_model(obj_file1_path,obj_file2_path,func_name,model_type):
    
    embed_json_file_path1=process_objects(obj_file1_path,TEMP_OUTPUT_DIR,model_type)
    embed_json_file_path2=process_objects(obj_file2_path,TEMP_OUTPUT_DIR,model_type)
    sim =calculate_similarity_by_func_name(embed_json_file_path1,embed_json_file_path2,func_name)
    return sim
 

def one_adversary(orig_ll_file_path:str,func_name,outputdir:str="",model_name:str=""):
    max_steps=30
    orig_ll_file_path=Path(orig_ll_file_path)
    orig_ll_name=orig_ll_file_path.name
    orig_ll_stem=orig_ll_file_path.stem

    temp_orig_out_file=TEMP_OUTPUT_DIR+f"/{orig_ll_name}_orig.out"
    _,_,orig_ll_temp_out_file=compile_ll_to_out(orig_ll_file_path,temp_orig_out_file,opt="-lm")

    #analysis ll to  acfg json 
    acfg_json_dir=f"{TEMP_OUTPUT_DIR}"
    output_acfg_json_path=f"{TEMP_OUTPUT_DIR}/{orig_ll_name}.feather.json"
    analysis_ll_to_acfg_json(orig_ll_file_path,acfg_json_dir)

    #get the Date of functions
    graphs=load_function_data(output_acfg_json_path)

    current_ll_file=orig_ll_file_path
    next_ll_file=f"{TEMP_OUTPUT_DIR}/{orig_ll_name}_temp_agent_obf.ll"

    for i,graph in enumerate(graphs):
        if graph.func_name==func_name:
            print(f"\n{'='*50}")
            print(f"Testing on function {func_name}")
            print(f"{'='*50}")

            done = False
            steps = 0
            
            result_date=[]
            sim_list=[]
            action_list=[]

            while not done and steps < max_steps:
                # 选择动作 (使用确定性策略)
                action, _, _ = agent.select_action(graph, deterministic=True)
                bb_idx, method_idx = action
                method_idx=random.randint(0,3)
                # method_idx=2
                bb_idx=random.randint(0,len(graph.block_names)-1)
                bb_idx=0



                flag=steps%2
                next_ll_file=f"{TEMP_OUTPUT_DIR}/{orig_ll_name}_temp_agent_obf_{flag}.ll"


                # method_name = ['EIS', 'GAR', 'OPA', 'BBS'][method_idx]
                method_name=["GarbageInsertion","InstructionSubstitution","SplitBlock","AddBasicBlock"][method_idx]
                basic_block_name=graph.block_names[bb_idx]
                #do the action
                temp_obf_ll_path=excute_obf(str(current_ll_file),str(next_ll_file),method_name,func_name,basic_block_name)

                # 获取当前信息
                temp_obf_out_file=TEMP_OUTPUT_DIR+f"/{orig_ll_name}_temp_agent_obf.out"
                _,_,temp_obf_out_file=compile_ll_to_out(temp_obf_ll_path,temp_obf_out_file,opt="-lm")

                # model_type=["bindiff","jtrans","clap","gemini"]
                # model_index=0
                # model_name=model_type[method_idx]
                if model_name=="bindiff":
                    pass
                    sim =get_bin_sim_with_simbol_by_functionname(temp_orig_out_file,temp_obf_out_file,func_name)
                else :
                    sim=sim_by_model(temp_orig_out_file,temp_obf_out_file,func_name,model_name)
                    pass
                print(basic_block_name)
                print(method_name)
                print(sim)

                result_date.append([basic_block_name,method_name,sim])
                print(basic_block_name, )
                sim_list.append(sim)
                action_list.append((action,basic_block_name,method_idx))


                if sim< SIM_YUZHI:
                    done=True

                current_ll_file=temp_obf_ll_path

                #analysis ll to  acfg json 
                opt_instnamer(current_ll_file,current_ll_file)
                acfg_json_dir=f"{TEMP_OUTPUT_DIR}"
                current_ll_file_name=Path(current_ll_file).name
                output_acfg_json_path=f"{TEMP_OUTPUT_DIR}/{current_ll_file_name}.feather.json"
                analysis_ll_to_acfg_json(current_ll_file,acfg_json_dir)

                #get the Date of functions
                graphs_temp=load_function_data(output_acfg_json_path)
                graph=graphs_temp[i]

                steps+=1
            print(result_date)
            with open (f"{OUTPUT_DIR}/{orig_ll_name}_{model_name}.json","w") as f:
                json.dump(result_date,f)
                pass
            final_ll_file=temp_obf_ll_path

    pass

def test():
    for model_type_index in range(4):
        ll_orig_path="/home/test/my_lib/openssl_test/openssl-obf-experiment/aes/aes_core_named.ll"
        func_name="AES_encrypt"
        model_type_list=["bindiff","jtrans","clap","gemini"]
        

        model_name=model_type_list[model_type_index]
        one_adversary(ll_orig_path,func_name,OUTPUT_DIR,model_name)

    pass
if __name__=="__main__":
    test()
