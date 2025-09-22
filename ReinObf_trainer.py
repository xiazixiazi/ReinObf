import torch
import torch.nn as nn
import torch.optim as optim
import torch_geometric.nn as geom_nn
import numpy as np
from collections import deque
import random
import matplotlib.pyplot as plt
from tqdm import tqdm
import networkx as nx
from torch_geometric.data import Data
import seaborn as sns
from pathlib import Path
import pandas as pd
import json
from datetime import datetime
import pickle
from utils import analysis_ll_to_acfg_json
from ACFG_analysis.json2acfg_data import load_function_data
from utils import compile_ll_to_out
from apply_obf_method import excute_obf
from size_runtime_cost import measure_overhead
import time

import sys
sys.path.append("/home/test/my_lib/key_bb_adversary_dataset/bindiff_model")
from BCSD.zonghe_jicheng import get_bin_sim_with_simbol_by_functionname
from utils import sim_by_model

OUTPUT_DIR="/home/test/my_lib/key_bb_adversary/ReinObf/output_dir"
TEMP_OUTPUT_DIR="/home/test/my_lib/key_bb_adversary/ReinObf/temp_output_dir"
sim_record_list=[]

sim_record_num_global=0
# 设置随机种子确保可重复性
torch.manual_seed(42)
np.random.seed(42)
random.seed(42)

class SimulatedAPIs:
    def __init__(self):
        # 存储函数状态
        self.function_state = {}
        # 记录混淆历史
        self.obfuscation_history = {}
        
    def acfg_api_new(self,ll_file_path,func_name):
        ll_file_name=Path(ll_file_path).name
        #analysis ll to  acfg json 
        acfg_json_dir=f"{TEMP_OUTPUT_DIR}"
        output_acfg_json_path=f"{TEMP_OUTPUT_DIR}/{ll_file_name}.feather.json"
        analysis_ll_to_acfg_json(ll_file_path,acfg_json_dir)

        #get the Date of functions
        graphs=load_function_data(output_acfg_json_path)
        
        for i, graph in enumerate(graphs):
            print(f"\nFunction {i+1}: {graph.func_name}")
            print(f"Node features shape: {graph.x.shape}")
            print(f"Edge index shape: {graph.edge_index.shape}")
            print(f"Block names: {graph.block_names}")
            print(f"Cumulative cost: {graph.cumulative_cost}")
            if(graph.func_name==func_name):
                target_func_graph=graph
                break
        return target_func_graph.x.numpy() , target_func_graph.edge_index.numpy(),target_func_graph

    def acfg_api(self, function_id):
        if function_id not in self.function_state:
            # 创建随机ACFG图 (5-15个基本块)
            num_nodes = random.randint(5, 15)
            
            # 创建随机图
            graph = nx.connected_watts_strogatz_graph(num_nodes, 3, 0.3)
            edge_index = torch.tensor(list(graph.edges)).t().contiguous()
            # 生成节点特征 (10维)
            node_features = np.zeros((num_nodes, 10))
            
            # 统计特征 (6维)
            node_features[:, 0] = np.random.randint(0, 3, num_nodes)  # 字符串常量
            node_features[:, 1] = np.random.randint(0, 10, num_nodes)  # 数值常量
            node_features[:, 2] = np.random.randint(1, 8, num_nodes)   # 转移指令
            node_features[:, 3] = np.random.randint(0, 4, num_nodes)   # 调用指令
            node_features[:, 4] = np.random.randint(5, 30, num_nodes)  # 总指令数
            node_features[:, 5] = np.random.randint(2, 15, num_nodes)  # 算术指令
            
            # 结构特征 (4维)
            degrees = np.array([d for _, d in graph.degree()])
            node_features[:, 6] = degrees / (num_nodes - 1)  # 度中心性
            
            # 接近中心性 (简化版)
            closeness = np.zeros(num_nodes)
            for i in range(num_nodes):
                path_lengths = nx.single_source_shortest_path_length(graph, i)
                total = sum(path_lengths.values())
                closeness[i] = (num_nodes - 1) / total if total > 0 else 0
            node_features[:, 7] = closeness
            
            # 支配者分数 (随机)
            node_features[:, 8] = np.random.uniform(0.1, 0.9, num_nodes)
            
            # 循环深度 (0-2)
            node_features[:, 9] = np.random.randint(0, 3, num_nodes)
            
            # 保存状态
            self.function_state[function_id] = {
                'node_features': node_features,
                'edge_index': edge_index,
                'original_size': np.random.randint(100, 500),
                'original_time': np.random.uniform(0.1, 5.0),
                'obf_count': np.zeros(num_nodes, dtype=int)
            }
        
        state = self.function_state[function_id]
        return state['node_features'], state['edge_index']
    
    def bindiff_api(self, original_id, obfuscated_id):
        orig_state = self.function_state[original_id]
        obf_state = self.function_state[obfuscated_id]
        
        # 基本相似度基于节点特征差异
        orig_features = orig_state['node_features']
        obf_features = obf_state['node_features']
        
        # 计算特征差异
        feature_diff = np.mean(np.abs(orig_features - obf_features[:len(orig_features)]))
        
        # 初始相似度很高
        base_sim = max(0.9 - feature_diff * 0.5, 0.1)
        
        # 应用混淆会降低相似度
        obf_count = np.sum(obf_state['obf_count'])
        sim = base_sim * (0.90 ** obf_count)  # 每次混淆降低20%相似度
        return max(sim, 0.05)  # 保持最小相似度
    
    def apply_obfuscation(self, function_id, bb_index, method):
        # 创建新函数ID
        new_id = f"{function_id}_{bb_index}_{method}"
        if new_id not in self.function_state:
            # 复制原始状态
            orig_state = self.function_state[function_id]
            node_features = orig_state['node_features'].copy()
            edge_index = orig_state['edge_index'].clone()
            obf_count = orig_state['obf_count'].copy()
            # 记录混淆操作
            obf_count[bb_index] += 1
            
            # 根据方法修改特征
            if method == 0:  # EIS: 等效指令替换
                node_features[bb_index, 4] += 2  # 增加指令数
                node_features[bb_index, 5] += 1  # 增加算术指令
            elif method == 1:  # GAR: 垃圾代码插入
                node_features[bb_index, 4] += random.randint(3, 8)  # 增加指令数
            elif method == 2:  # OPA: 不透明谓词
                # 增加控制流复杂性
                node_features[bb_index, 2] += 1  # 转移指令
                node_features[bb_index, 6] = min(node_features[bb_index, 6] + 0.1, 1.0)  # 度中心性
            elif method == 3:  # BBS: 基本块分割
                node_features[bb_index, 4] += random.randint(3, 8)  # 增加指令数
            
            # 保存新状态
            self.function_state[new_id] = {
                'node_features': node_features,
                'edge_index': edge_index,
                'original_size': orig_state['original_size'],
                'original_time': orig_state['original_time'],
                'obf_count': obf_count
            }
        
        return new_id
    
    def measure_overhead_old(self, orig_id, obf_id):
        """测量性能开销"""
        orig_state = self.function_state[orig_id]
        obf_state = self.function_state[obf_id]
        
        # 计算大小开销
        orig_size = orig_state['original_size']
        obf_size = orig_size * (1 + 0.05 * np.sum(obf_state['obf_count']))
        
        # 计算时间开销
        orig_time = orig_state['original_time']
        obf_time = orig_time * (1 + 0.03 * np.sum(obf_state['obf_count']))
        
        return (obf_size - orig_size) / orig_size, (obf_time - orig_time) / orig_time

# ===================== 强化学习环境 =====================
class ObfuscationEnv:
    def __init__(self, ll_orig_file_path,target_function, model_name="bindiff",max_steps=20, sim_threshold=0.3, apis=None):
        self.apis = apis or SimulatedAPIs()
        self.ll_file_path=ll_orig_file_path
        self.original_id = f"{target_function}"
        self.current_id = self.original_id
        self.model_name=model_name
        self.func_name=target_function
        self.output_dir=str(Path(OUTPUT_DIR)/f"{Path(ll_orig_file_path).name}_{target_function}_{model_name}")

        self.original_ll_file=self.ll_file_path
        self.original_ll_name=Path(self.original_ll_file).name
        self.current_ll_file=self.original_ll_file

        self.max_steps = max_steps
        self.sim_threshold = sim_threshold
        self.step_count = 0
        self.cumulative_size_increase = 0.0
        self.cumulative_time_increase = 0.0
        self.steps=0
        self.sim_record_list=[]
        
        # 初始ACFG提取
        self.node_features, self.edge_index,_ = self.apis.acfg_api_new(self.ll_file_path,self.current_id)

        #self.ll_file_path
        # 获取当前信息
        orig_ll_name=Path(self.original_ll_file).name
        temp_obf_out_file=TEMP_OUTPUT_DIR+f"/{orig_ll_name}_temp_ori.out"
        _,_,self.temp_ori_out_file=compile_ll_to_out(self.original_ll_file,temp_obf_out_file,opt="-lm")

        self.initial_sim=1.0
        self.prev_sim = self.initial_sim
        
    def reset(self):
        self.current_id = self.original_id
        self.step_count = 0
        self.cumulative_size_increase = 0.0
        self.cumulative_time_increase = 0.0
        self.node_features, self.edge_index,data_orig_ll = self.apis.acfg_api_new(self.original_ll_file,self.current_id)
        self.prev_sim = self.initial_sim
        return data_orig_ll
    
    def get_state(self):
        self.node_features, self.edge_index,data_orig_ll = self.apis.acfg_api_new(self.original_ll_file,self.current_id)
        return data_orig_ll
        return Data(
            x=torch.tensor(self.node_features, dtype=torch.float),
            edge_index=self.edge_index,
            cumulative_cost=torch.tensor(
                [self.cumulative_size_increase, self.cumulative_time_increase],
                dtype=torch.float
            )
        )
    
    def step(self, action,state):
        bb_idx, method_idx = action

        method_name=["GarbageInsertion","InstructionSubstitution","SplitBlock","AddBasicBlock"][method_idx]
        basic_block_name=state.block_names[bb_idx]
        flag=self.steps %2
        next_ll_file=f"{TEMP_OUTPUT_DIR}/{self.original_ll_name}_temp_agent_obf_{flag}.ll"
        temp_obf_ll_path=excute_obf(str(self.current_ll_file),str(next_ll_file),method_name,self.func_name,basic_block_name)
        self.steps+=1

        # 获取当前信息
        temp_obf_out_file=TEMP_OUTPUT_DIR+f"/{self.original_ll_name}_temp_agent_obf.out"
        _,_,temp_obf_out_file=compile_ll_to_out(temp_obf_ll_path,temp_obf_out_file,opt="-lm")

        if self.model_name=="bindiff":
            new_sim =get_bin_sim_with_simbol_by_functionname(self.temp_ori_out_file,temp_obf_out_file,self.func_name)
        else :
            new_sim=sim_by_model(self.temp_ori_out_file,temp_obf_out_file,self.func_name,self.model_name)
        
        print(f"the new similary : {new_sim}")

        size_inc, time_inc = measure_overhead(self.temp_ori_out_file, temp_obf_out_file,self.func_name)
        # 更新累计开销
        self.cumulative_size_increase = size_inc
        self.cumulative_time_increase = time_inc 

        # 计算奖励
        sim_delta = self.prev_sim - new_sim
        reward = self._calculate_reward(sim_delta)
        
        # 更新状态
        # self.current_id = new_id
        self.current_ll_file=temp_obf_ll_path
        self.prev_sim = new_sim
        self.step_count += 1
        self.node_features, self.edge_index,next_state = self.apis.acfg_api_new(self.current_ll_file,self.func_name)
        
        # 检查终止条件
        done = False
        if new_sim < self.sim_threshold:
            reward += 20.0  # 成功奖励
            done = True
        elif self.step_count >= self.max_steps:
            done = True

        self.sim_record_list.append({"basicblock_name":basic_block_name,
                                     "method_name":method_name,
                                     "similarity":new_sim,
                                     "size_increase_rate":self.cumulative_size_increase,
                                     "time_increase_rate":self.cumulative_time_increase,
                                     "Max_interial":done})
        # next_state = self.get_state()
        return next_state, reward, done, new_sim
    
    def _calculate_reward(self, sim_delta):
        # 论文中的奖励公式 (α=1.0, β=0.3, ωs=0.01, ωt=0.05)
        effectiveness = sim_delta * 10.0
        cost_penalty = -(
            0.01 * self.cumulative_size_increase + 
            0.05 * self.cumulative_time_increase
        )
        return effectiveness + 0.3 * cost_penalty


# ===================== 智能体网络架构 =====================
class ReinObfAgent(nn.Module):
    def __init__(self, node_feat_dim=10, embed_dim=128, num_ops=4):
        super().__init__()
        self.embed_dim = embed_dim
        
        # GAT编码器 (3层)
        self.gat1 = geom_nn.GATConv(node_feat_dim, embed_dim//2, heads=4)
        self.gat2 = geom_nn.GATConv(embed_dim//2 * 4, embed_dim//2, heads=4)
        self.gat3 = geom_nn.GATConv(embed_dim//2 * 4, embed_dim, heads=1)
        
        # 节点选择策略 (加入累计开销特征)
        self.node_policy = nn.Sequential(
            nn.Linear(embed_dim * 2 + 2, 256),  # +2 for cost features
            nn.ReLU(),
            nn.Linear(256, 1)
        )
        
        # 操作选择策略
        self.op_policy = nn.Sequential(
            nn.Linear(embed_dim * 2 + 2, 256),  # +2 for cost features
            nn.ReLU(),
            nn.Linear(256, num_ops)
        )
        
        # 价值函数
        self.value_net = nn.Sequential(
            nn.Linear(embed_dim + 2, 256),  # +2 for cost features
            nn.ReLU(),
            nn.Linear(256, 1)
        )
        
        # 激活函数
        self.relu = nn.ReLU()
    
    def forward(self, data):
        x, edge_index, cost = data.x, data.edge_index, data.cumulative_cost
        
        # GAT编码
        x1 = self.relu(self.gat1(x, edge_index))
        x2 = self.relu(self.gat2(x1, edge_index))
        node_embeds = self.relu(self.gat3(x2, edge_index))
        
        # 全局图嵌入 (平均池化)
        global_embed = torch.mean(node_embeds, dim=0)
        
        # 拼接累计开销特征
        cost_feature = cost.repeat(len(node_embeds), 1)
        
        # 节点选择概率 (解决单节点问题)
        node_inputs = torch.cat([
            node_embeds,
            global_embed.repeat(len(node_embeds), 1),
            cost_feature
        ], dim=1)
        
        node_logits = self.node_policy(node_inputs)
        if node_logits.dim() > 1 and node_logits.size(1) == 1:
            node_logits = node_logits.squeeze(1)  # 保持维度一致性
        node_probs = torch.softmax(node_logits, dim=0)
        
        # 操作选择概率
        op_logits = self.op_policy(node_inputs)
        op_probs = torch.softmax(op_logits, dim=1)
        
        # 状态价值 (加入累计开销)
        value_input = torch.cat([global_embed, cost], dim=0)
        state_value = self.value_net(value_input.unsqueeze(0)).squeeze(0)
        
        return node_probs, op_probs, state_value, node_embeds
    
    def select_action(self, state,deterministic=False):
        with torch.no_grad():
            node_probs, op_probs, _, _ = self.forward(state)

        if deterministic:
            # 确定性选择：选择概率最高的节点和操作
            node_idx = torch.argmax(node_probs).item()
            op_idx = torch.argmax(op_probs[node_idx]).item()
        else:
            # 采样选择
            node_idx = torch.multinomial(node_probs, 1).item()
            op_idx = torch.multinomial(op_probs[node_idx], 1).item()
        
        # 计算对数概率
        node_log_prob = torch.log(node_probs[node_idx] + 1e-8)
        op_log_prob = torch.log(op_probs[node_idx][op_idx] + 1e-8)
        
        return (node_idx, op_idx), node_log_prob, op_log_prob

# ===================== PPO训练器 =====================

class PPOTrainer:
    def __init__(self, agent, env, lr=3e-4, gamma=0.99, clip_eps=0.2, batch_size=64):
        # ... 初始化代码保持不变 ...
        self.ema_alpha = 0.2  # EMA平滑因子
        self.ema_reward = None  # EMA奖励值
        self.agent = agent
        self.env = env
        self.optimizer = optim.Adam(agent.parameters(), lr=lr)
        self.gamma = gamma
        self.clip_eps = clip_eps
        self.batch_size = batch_size
        self.memory = deque(maxlen=2048)
        self.stats = {
            'rewards': [],
            'similarity': [],
            'size_overhead': [],
            'time_overhead': []
        }
    
    def collect_experience(self, num_episodes):
        episode_rewards = []
        episode_sims = []  # 初始化列表来存储每个episode的最终相似度
        
        for _ in range(num_episodes):
            state = self.env.reset()
            self.env.current_ll_file = self.env.original_ll_file

            sim_record_list=self.env.sim_record_list=[]

            done = False
            total_reward = 0
            final_sim = 1.0  # 初始相似度为1.0
                        
            while not done:
                # 选择动作
                (node_idx, op_idx), node_log_prob, op_log_prob = self.agent.select_action(state)
                action = (node_idx, op_idx)
                total_log_prob = node_log_prob + op_log_prob
                
                # 执行动作
                next_state, reward, done, sim = self.env.step(action, state)
                final_sim = sim  # 记录每一步的相似度，但最终我们取最后一步的相似度
                total_reward += reward
                
                # 计算下一个状态值
                with torch.no_grad():
                    _, _, next_value, _ = self.agent(next_state)
                    if done:
                        next_value = torch.tensor(0.0)
                
                # 存储经验
                self.memory.append({
                    'state': state,
                    'action': action,
                    'reward': reward,
                    'log_prob': total_log_prob,
                    'value': self.agent(state)[2],
                    'next_value': next_value,
                    'done': done
                })
                
                state = next_state
            
            #记录 相似度变化
            Path(self.env.output_dir).mkdir(parents=True,exist_ok=True)
            sim_record_json_path=Path(f"{self.env.output_dir}/{Path(self.env.original_ll_file).name}_{self.env.model_name}.json")
            
            if not sim_record_json_path.exists():
                with open(sim_record_json_path,"w") as f:
                    json.dump({0:sim_record_list},f)
            else:
                with open(sim_record_json_path,"r")as  f:
                    data_sim_record=json.load(f)

                data_sim_record[len(data_sim_record.keys())]=sim_record_list

                with open(sim_record_json_path,"w")as  f:
                    json.dump(data_sim_record,f)


            # 记录统计信息
            self.stats['rewards'].append(total_reward)
            self.stats['similarity'].append(final_sim)
            self.stats['size_overhead'].append(self.env.cumulative_size_increase)
            self.stats['time_overhead'].append(self.env.cumulative_time_increase)
            episode_rewards.append(total_reward)
            episode_sims.append(final_sim)  # 将最终相似度添加到列表
        
        return np.mean(episode_rewards), np.mean(episode_sims)  # 返回平均奖励和平均相似度
    
    # 添加train方法
    def train(self):
        if len(self.memory) < self.batch_size:
            return 0, 0
        
        # 准备训练数据
        states = [exp['state'] for exp in self.memory]
        actions = [exp['action'] for exp in self.memory]
        rewards = torch.tensor([exp['reward'] for exp in self.memory], dtype=torch.float)
        old_log_probs = torch.tensor([exp['log_prob'].item() for exp in self.memory], dtype=torch.float)
        old_values = torch.tensor([exp['value'].item() for exp in self.memory], dtype=torch.float)
        next_values = torch.tensor([exp['next_value'].item() for exp in self.memory], dtype=torch.float)
        dones = torch.tensor([exp['done'] for exp in self.memory], dtype=torch.float)
        
        # 计算优势函数和回报
        advantages = torch.zeros_like(rewards)
        returns = torch.zeros_like(rewards)
        
        # 反向计算GAE
        next_advantage = 0
        for i in reversed(range(len(rewards))):
            # 使用存储的next_values
            delta = rewards[i] + self.gamma * next_values[i] * (1 - dones[i]) - old_values[i]
            advantages[i] = delta + self.gamma * next_advantage * (1 - dones[i])
            next_advantage = advantages[i]
        
        # 标准化优势
        advantages = (advantages - advantages.mean()) / (advantages.std() + 1e-8)
        
        # 计算回报
        returns = advantages + old_values
        
        # 训练循环
        policy_losses = []
        value_losses = []
        
        indices = np.arange(len(self.memory))
        np.random.shuffle(indices)
        
        for start in range(0, len(self.memory), self.batch_size):
            end = start + self.batch_size
            batch_idx = indices[start:end]
            
            batch_states = [states[i] for i in batch_idx]
            batch_actions = [actions[i] for i in batch_idx]
            batch_old_log_probs = old_log_probs[batch_idx]
            batch_advantages = advantages[batch_idx]
            batch_returns = returns[batch_idx]
            
            # 计算新策略概率
            new_log_probs = []
            new_values = []
            for i, state in enumerate(batch_states):
                node_idx, op_idx = batch_actions[i]
                node_probs, op_probs, value, _ = self.agent(state)
                node_log_prob = torch.log(node_probs[node_idx] + 1e-8)
                op_log_prob = torch.log(op_probs[node_idx][op_idx] + 1e-8)
                new_log_probs.append(node_log_prob + op_log_prob)
                new_values.append(value)
            
            new_log_probs = torch.stack(new_log_probs)
            new_values = torch.stack(new_values).squeeze()
            
            # 计算比率 (新策略概率 / 旧策略概率)
            ratios = torch.exp(new_log_probs - batch_old_log_probs)
            
            # PPO损失
            surr1 = ratios * batch_advantages
            surr2 = torch.clamp(ratios, 1-self.clip_eps, 1+self.clip_eps) * batch_advantages
            policy_loss = -torch.min(surr1, surr2).mean()
            
            # 价值损失
            value_loss = nn.MSELoss()(new_values, batch_returns)
            
            # 熵奖励
            entropy = -torch.mean(ratios * torch.log(ratios + 1e-8))
            
            # 总损失
            loss = policy_loss + 0.5 * value_loss - 0.01 * entropy
            
            # 优化步骤
            self.optimizer.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(self.agent.parameters(), 0.5)
            self.optimizer.step()
            
            policy_losses.append(policy_loss.item())
            value_losses.append(value_loss.item())
        
        return np.mean(policy_losses), np.mean(value_losses)
    
    # 添加EMA平滑奖励到统计数据中
    def plot_stats(self):
        # 计算EMA平滑奖励
        ema_rewards = []
        current_ema = None
        alpha = 0.2  # EMA平滑因子
        
        for reward in self.stats['rewards']:
            if current_ema is None:
                current_ema = reward
            else:
                current_ema = alpha * reward + (1 - alpha) * current_ema
            ema_rewards.append(current_ema)
        
        # 计算EMA平滑相似度
        ema_sims = []
        current_ema_sim = None
        for sim in self.stats['similarity']:
            if current_ema_sim is None:
                current_ema_sim = sim
            else:
                current_ema_sim = alpha * sim + (1 - alpha) * current_ema_sim
            ema_sims.append(current_ema_sim)
        
            # 创建DataFrame用于绘图
        stats_df = pd.DataFrame({
            'Episode': range(len(self.stats['rewards'])),
            'Reward': self.stats['rewards'],
            'EMA_Reward': ema_rewards,
            'Similarity': self.stats['similarity'],
            'EMA_Similarity': ema_sims,
            'Size_Overhead_%': [x * 100 for x in self.stats['size_overhead']],
            'Time_Overhead_%': [x * 100 for x in self.stats['time_overhead']]
        })
        
        # 获取当前时间并格式化为字符串
        now = datetime.now().strftime("%Y%m%d_%H%M%S")
        Path(self.env.output_dir).mkdir(parents=True, exist_ok=True)
        
        # 生成基本文件名
        base_name = f"training_stats_{Path(self.env.ll_file_path).name}_{self.env.func_name}_{self.env.model_name}_{now}"
        
        # 1. 保存完整stats对象为pickle
        pickle_path = f"{self.env.output_dir}/{base_name}.pkl"
        with open(pickle_path, 'wb') as f:
            pickle.dump(self.stats, f)
        print(f"Saved full training stats to pickle: {pickle_path}")
        
        # 2. 保存数据到CSV文件
        csv_path = f"{self.env.output_dir}/{base_name}.csv"
        stats_df.to_csv(csv_path, index=False)
        print(f"Saved training stats data to CSV: {csv_path}")
        
        # 3. 保存绘图数据到CSV (单独文件)
        plot_csv_path = f"{self.env.output_dir}/{base_name}_plot_data.csv"
        stats_df.to_csv(plot_csv_path, index=False)
        print(f"Saved plot-specific data to CSV: {plot_csv_path}")
        
        # 创建图表函数 - 减少重复代码
        def save_individual_plot(ax, plot_name):
            """从子图创建并保存独立图表"""
            fig_ind = plt.figure(figsize=(8, 6), dpi=300)
            ax_ind = fig_ind.add_subplot(111)
            
            # 复制原图内容
            for line in ax.get_lines():
                xdata = line.get_xdata()
                ydata = line.get_ydata()
                label = line.get_label()
                color = line.get_color()
                linestyle = line.get_linestyle()
                linewidth = line.get_linewidth()
                alpha = line.get_alpha() or 1.0  # 如果alpha为None则设为1.0
                
                ax_ind.plot(xdata, ydata, label=label, color=color, 
                            linestyle=linestyle, linewidth=linewidth, alpha=alpha)
            
            # 复制标题和标签
            ax_ind.set_title(ax.get_title(), fontsize=16)
            ax_ind.set_xlabel(ax.get_xlabel(), fontsize=14)
            ax_ind.set_ylabel(ax.get_ylabel(), fontsize=14)
            
            # 复制水平线（如相似度阈值）
            for hline in ax.get_lines():
                if hline.get_linestyle() == '--':  # 虚线通常是阈值线
                    ax_ind.axhline(y=hline.get_ydata()[0], 
                                    color=hline.get_color(), 
                                    linestyle='--', 
                                    label=hline.get_label())
            
            # 复制图例
            if ax.get_legend() is not None:
                handles, labels = ax.get_legend_handles_labels()
                ax_ind.legend(handles, labels)
            
            # 设置网格
            ax_ind.grid(True, linestyle='--', alpha=0.7)
            
            # 保存独立图表
            plot_path = f"{self.env.output_dir}/{plot_name}_{base_name}"
            fig_ind.savefig(f"{plot_path}.pdf", bbox_inches='tight')
            fig_ind.savefig(f"{plot_path}.png", bbox_inches='tight')
            plt.close(fig_ind)
            print(f"Saved individual plot: {plot_path}.pdf/.png")
        
        # 2. 创建高质量合成图表
        plt.figure(figsize=(12, 8), dpi=300)
        sns.set_style("whitegrid")
        sns.set_context("paper", font_scale=1.4)
        
        # 奖励曲线（原始和EMA）
        ax1 = plt.subplot(2, 2, 1)
        sns.lineplot(data=stats_df, x='Episode', y='Reward', color='royalblue', 
                    alpha=0.3, label='Raw Reward')
        sns.lineplot(data=stats_df, x='Episode', y='EMA_Reward', color='royalblue', 
                    linewidth=2, label='EMA Reward')
        plt.title('Training Reward', fontsize=16)
        plt.xlabel('Episode', fontsize=14)
        plt.ylabel('Reward', fontsize=14)
        plt.legend()
        
        # 相似度曲线（原始和EMA）
        ax2 = plt.subplot(2, 2, 2)
        sns.lineplot(data=stats_df, x='Episode', y='Similarity', color='forestgreen', 
                    alpha=0.3, label='Raw Similarity')
        sns.lineplot(data=stats_df, x='Episode', y='EMA_Similarity', color='forestgreen', 
                    linewidth=2, label='EMA Similarity')
        plt.title('Final Similarity Score', fontsize=16)
        plt.xlabel('Episode', fontsize=14)
        plt.ylabel('Similarity', fontsize=14)
        plt.axhline(y=self.env.sim_threshold, color='r', linestyle='--', 
                    label=f'Threshold ({self.env.sim_threshold})')
        plt.legend()
        
        # 大小开销
        ax3 = plt.subplot(2, 2, 3)
        sns.lineplot(data=stats_df, x='Episode', y='Size_Overhead_%', 
                    color='darkorange', linewidth=2)
        plt.title('Size Overhead', fontsize=16)
        plt.xlabel('Episode', fontsize=14)
        plt.ylabel('Size Increase (%)', fontsize=14)
        
        # 时间开销
        ax4 = plt.subplot(2, 2, 4)
        sns.lineplot(data=stats_df, x='Episode', y='Time_Overhead_%', 
                    color='purple', linewidth=2)
        plt.title('Time Overhead', fontsize=16)
        plt.xlabel('Episode', fontsize=14)
        plt.ylabel('Time Increase (%)', fontsize=14)
        
        plt.tight_layout()
        
        # 保存合成图表
        composite_path = f"{self.env.output_dir}/composite_{base_name}"
        plt.savefig(f"{composite_path}.pdf", bbox_inches='tight')
        plt.savefig(f"{composite_path}.png", bbox_inches='tight')
        plt.close()
        print(f"Saved composite plot: {composite_path}.pdf/.png")
        
        # 3. 创建并保存四个独立图表
        save_individual_plot(ax1, "training_reward")
        save_individual_plot(ax2, "similarity_score")
        save_individual_plot(ax3, "size_overhead")
        save_individual_plot(ax4, "time_overhead")
        
        # 4. 返回保存的文件路径信息
        return {
            'csv': csv_path,
            'composite_pdf': f"{composite_path}.pdf",
            'composite_png': f"{composite_path}.png",
            'individual_plots': [
                f"{self.env.output_dir}/training_reward_{base_name}.pdf",
                f"{self.env.output_dir}/training_reward_{base_name}.png",
                f"{self.env.output_dir}/similarity_score_{base_name}.pdf",
                f"{self.env.output_dir}/similarity_score_{base_name}.png",
                f"{self.env.output_dir}/size_overhead_{base_name}.pdf",
                f"{self.env.output_dir}/size_overhead_{base_name}.png",
                f"{self.env.output_dir}/time_overhead_{base_name}.pdf",
                f"{self.env.output_dir}/time_overhead_{base_name}.png"
            ]
        }




    # 添加EMA平滑奖励到统计数据中
    def plot_stats_ok_with_one_graph_nosavedate(self):
        # 计算EMA平滑奖励
        ema_rewards = []
        current_ema = None
        alpha = 0.2  # EMA平滑因子
        
        for reward in self.stats['rewards']:
            if current_ema is None:
                current_ema = reward
            else:
                current_ema = alpha * reward + (1 - alpha) * current_ema
            ema_rewards.append(current_ema)
        
        # 计算EMA平滑相似度
        ema_sims = []
        current_ema_sim = None
        for sim in self.stats['similarity']:
            if current_ema_sim is None:
                current_ema_sim = sim
            else:
                current_ema_sim = alpha * sim + (1 - alpha) * current_ema_sim
            ema_sims.append(current_ema_sim)
        
        # 创建DataFrame用于绘图
        stats_df = pd.DataFrame({
            'Episode': range(len(self.stats['rewards'])),
            'Reward': self.stats['rewards'],
            'EMA Reward': ema_rewards,
            'Similarity': self.stats['similarity'],
            'EMA Similarity': ema_sims,
            'Size Overhead (%)': [x * 100 for x in self.stats['size_overhead']],
            'Time Overhead (%)': [x * 100 for x in self.stats['time_overhead']]
        })
        
        # 创建高质量图表
        plt.figure(figsize=(12, 8), dpi=300)
        sns.set_style("whitegrid")
        sns.set_context("paper", font_scale=1.4)
        
        # 奖励曲线（原始和EMA）
        plt.subplot(2, 2, 1)
        sns.lineplot(data=stats_df, x='Episode', y='Reward', color='royalblue', 
                     alpha=0.3, label='Raw Reward')
        sns.lineplot(data=stats_df, x='Episode', y='EMA Reward', color='royalblue', 
                     linewidth=2, label='EMA Reward')
        plt.title('Training Reward', fontsize=16)
        plt.xlabel('Episode', fontsize=14)
        plt.ylabel('Reward', fontsize=14)
        plt.legend()
        
        # 相似度曲线（原始和EMA）
        plt.subplot(2, 2, 2)
        sns.lineplot(data=stats_df, x='Episode', y='Similarity', color='forestgreen', 
                     alpha=0.3, label='Raw Similarity')
        sns.lineplot(data=stats_df, x='Episode', y='EMA Similarity', color='forestgreen', 
                     linewidth=2, label='EMA Similarity')
        plt.title('Final Similarity Score', fontsize=16)
        plt.xlabel('Episode', fontsize=14)
        plt.ylabel('Similarity', fontsize=14)
        plt.axhline(y=self.env.sim_threshold, color='r', linestyle='--', 
                    label=f'Threshold ({self.env.sim_threshold})')
        plt.legend()
        
        # 大小开销
        plt.subplot(2, 2, 3)
        sns.lineplot(data=stats_df, x='Episode', y='Size Overhead (%)', 
                     color='darkorange', linewidth=2)
        plt.title('Size Overhead', fontsize=16)
        plt.xlabel('Episode', fontsize=14)
        plt.ylabel('Size Increase (%)', fontsize=14)
        
        # 时间开销
        plt.subplot(2, 2, 4)
        sns.lineplot(data=stats_df, x='Episode', y='Time Overhead (%)', 
                     color='purple', linewidth=2)
        plt.title('Time Overhead', fontsize=16)
        plt.xlabel('Episode', fontsize=14)
        plt.ylabel('Time Increase (%)', fontsize=14)
        
        plt.tight_layout()

        # 获取当前时间并格式化为字符串
        now = datetime.now().strftime("%Y%m%d_%H%M%S")  # 格式：年月日_时分秒
        # output_dir_specify=f"{OUTPUT_DIR}/{Path(env.ll_file_path).name}_{env.func_name}_{env.model_name}"
        Path(self.env.output_dir).mkdir(parents=True,exist_ok=True)

        training_stats_name=f"training_stats_{Path(self.env.ll_file_path).name}_{self.env.func_name}_{self.env.model_name}_{now}"
        training_stats_pdf_path=f"{self.env.output_dir}/{training_stats_name}.pdf"
        training_stats_png_path=f"{self.env.output_dir}/{training_stats_name}.pdf"

        plt.savefig(training_stats_pdf_path, bbox_inches='tight')
        plt.savefig(training_stats_png_path, bbox_inches='tight')
        plt.close()
        
        # 创建单独的EMA奖励和相似度图表（科研论文专用）
        self._plot_scientific_chart(stats_df)
    
    def _plot_scientific_chart(self, stats_df):
        """绘制科研论文专用的高质量图表"""
        plt.figure(figsize=(10, 6), dpi=300)
        sns.set_style("whitegrid")
        sns.set_context("paper", font_scale=1.6)
        
        # 创建双Y轴图表
        ax1 = plt.gca()
        ax2 = ax1.twinx()
        
        # 绘制EMA奖励（左轴）
        sns.lineplot(data=stats_df, x='Episode', y='EMA Reward', color='royalblue', 
                     linewidth=3, ax=ax1, label='Reward (EMA)')
        ax1.set_xlabel('Training Episode', fontsize=16)
        ax1.set_ylabel('Reward', fontsize=16, color='royalblue')
        ax1.tick_params(axis='y', labelcolor='royalblue')
        ax1.grid(True, linestyle='--', alpha=0.7)
        
        # 绘制EMA相似度（右轴）
        sns.lineplot(data=stats_df, x='Episode', y='EMA Similarity', color='forestgreen', 
                     linewidth=3, ax=ax2, label='Similarity (EMA)')
        ax2.set_ylabel('Similarity Score', fontsize=16, color='forestgreen')
        ax2.tick_params(axis='y', labelcolor='forestgreen')
        
        # 添加阈值线
        ax2.axhline(y=self.env.sim_threshold, color='r', linestyle='--', linewidth=2, 
                    label=f'Target Threshold ({self.env.sim_threshold})')
        
        # 添加图例
        lines1, labels1 = ax1.get_legend_handles_labels()
        lines2, labels2 = ax2.get_legend_handles_labels()
        ax2.legend(lines1 + lines2, labels1 + labels2, loc='upper center', 
                  bbox_to_anchor=(0.5, -0.15), ncol=3, fontsize=12)
        
        plt.title('Reinforcement Learning Training Progress', fontsize=18, pad=20)
        plt.tight_layout()
        plt.subplots_adjust(bottom=0.2)  # 为底部图例留出空间
        
        # 保存科研图表
        # 获取当前时间并格式化为字符串
        now = datetime.now().strftime("%Y%m%d_%H%M%S")  # 格式：年月日_时分秒
        # output_dir_specify=f"{OUTPUT_DIR}/{Path(env.ll_file_path).name}_{env.func_name}_{env.model_name}"
        Path(self.env.output_dir).mkdir(parents=True,exist_ok=True)

        scientific_training_progress_name=f"scientific_training_progress_{Path(self.env.ll_file_path).name}_{self.env.func_name}_{self.env.model_name}_{now}"
        scientific_training_progress_pdf_path=f"{self.env.output_dir}/{scientific_training_progress_name}.pdf"
        scientific_training_progress_png_path=f"{self.env.output_dir}/{scientific_training_progress_name}.png"
        plt.savefig(scientific_training_progress_pdf_path, bbox_inches='tight')
        plt.savefig(scientific_training_progress_png_path, bbox_inches='tight')

        # plt.savefig('scientific_training_progress.pdf', bbox_inches='tight')
        # plt.savefig('scientific_training_progress.png', bbox_inches='tight')
        plt.close()

class PPOTrainer_old:
    def __init__(self, agent, env, lr=3e-4, gamma=0.99, clip_eps=0.2, batch_size=64):
        self.agent = agent
        self.env = env
        self.optimizer = optim.Adam(agent.parameters(), lr=lr)
        self.gamma = gamma
        self.clip_eps = clip_eps
        self.batch_size = batch_size
        self.memory = deque(maxlen=2048)
        self.stats = {
            'rewards': [],
            'similarity': [],
            'size_overhead': [],
            'time_overhead': []
        }
    
    def collect_experience(self, num_episodes):
        episode_rewards = []
        episode_sims = []
        
        for _ in range(num_episodes):
            state = self.env.reset()

            self.env.current_ll_file=self.env.original_ll_file

            done = False
            total_reward = 0
            final_sim = 1.0
            
            while not done:
                # 选择动作
                (node_idx, op_idx), node_log_prob, op_log_prob = self.agent.select_action(state)
                action = (node_idx, op_idx)
                total_log_prob = node_log_prob + op_log_prob
                
                # 执行动作
                next_state, reward, done, sim = self.env.step(action,state)
                final_sim = sim
                total_reward += reward
                
                # 计算下一个状态值
                with torch.no_grad():
                    _, _, next_value, _ = self.agent(next_state)
                    if done:
                        next_value = torch.tensor(0.0)
                
                # 存储经验 (包含下一个状态值)
                self.memory.append({
                    'state': state,
                    'action': action,
                    'reward': reward,
                    'log_prob': total_log_prob,
                    'value': self.agent(state)[2],
                    'next_value': next_value,
                    'done': done
                })
                
                state = next_state
            
            # 记录统计信息
            self.stats['rewards'].append(total_reward)
            self.stats['similarity'].append(final_sim)
            self.stats['size_overhead'].append(self.env.cumulative_size_increase)
            self.stats['time_overhead'].append(self.env.cumulative_time_increase)
            episode_rewards.append(total_reward)
            episode_sims.append(final_sim)
        
        return np.mean(episode_rewards), np.mean(episode_sims)
    
    def train(self):
        if len(self.memory) < self.batch_size:
            return 0, 0
        
        # 准备训练数据
        states = [exp['state'] for exp in self.memory]
        actions = [exp['action'] for exp in self.memory]
        rewards = torch.tensor([exp['reward'] for exp in self.memory], dtype=torch.float)
        old_log_probs = torch.tensor([exp['log_prob'].item() for exp in self.memory], dtype=torch.float)
        old_values = torch.tensor([exp['value'].item() for exp in self.memory], dtype=torch.float)
        next_values = torch.tensor([exp['next_value'].item() for exp in self.memory], dtype=torch.float)
        dones = torch.tensor([exp['done'] for exp in self.memory], dtype=torch.float)
        
        # 修正GAE计算
        advantages = torch.zeros_like(rewards)
        returns = torch.zeros_like(rewards)
        
        # 反向计算GAE
        next_advantage = 0
        for i in reversed(range(len(rewards))):
            # 使用存储的next_values
            delta = rewards[i] + self.gamma * next_values[i] * (1 - dones[i]) - old_values[i]
            advantages[i] = delta + self.gamma * next_advantage * (1 - dones[i])
            next_advantage = advantages[i]
        
        # 标准化优势
        advantages = (advantages - advantages.mean()) / (advantages.std() + 1e-8)
        
        # 计算回报
        returns = advantages + old_values
        
        # 训练循环
        policy_losses = []
        value_losses = []
        
        indices = np.arange(len(self.memory))
        np.random.shuffle(indices)
        
        for start in range(0, len(self.memory), self.batch_size):
            end = start + self.batch_size
            batch_idx = indices[start:end]
            
            batch_states = [states[i] for i in batch_idx]
            batch_actions = [actions[i] for i in batch_idx]
            batch_old_log_probs = old_log_probs[batch_idx]
            batch_advantages = advantages[batch_idx]
            batch_returns = returns[batch_idx]
            
            # 计算新策略概率
            new_log_probs = []
            new_values = []
            for i, state in enumerate(batch_states):
                node_idx, op_idx = batch_actions[i]
                node_probs, op_probs, value, _ = self.agent(state)
                node_log_prob = torch.log(node_probs[node_idx] + 1e-8)
                op_log_prob = torch.log(op_probs[node_idx][op_idx] + 1e-8)
                new_log_probs.append(node_log_prob + op_log_prob)
                new_values.append(value)
            
            new_log_probs = torch.stack(new_log_probs)
            new_values = torch.stack(new_values).squeeze()
            
            # 计算比率 (新策略概率 / 旧策略概率)
            ratios = torch.exp(new_log_probs - batch_old_log_probs)
            
            # PPO损失
            surr1 = ratios * batch_advantages
            surr2 = torch.clamp(ratios, 1-self.clip_eps, 1+self.clip_eps) * batch_advantages
            policy_loss = -torch.min(surr1, surr2).mean()
            
            # 价值损失
            value_loss = nn.MSELoss()(new_values, batch_returns)
            
            # 熵奖励
            entropy = -torch.mean(ratios * torch.log(ratios + 1e-8))
            
            # 总损失
            loss = policy_loss + 0.5 * value_loss - 0.01 * entropy
            
            # 优化步骤
            self.optimizer.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(self.agent.parameters(), 0.5)
            self.optimizer.step()
            
            policy_losses.append(policy_loss.item())
            value_losses.append(value_loss.item())
        
        return np.mean(policy_losses), np.mean(value_losses)
    
    def plot_stats_old(self):
        plt.figure(figsize=(15, 10))
        
        plt.subplot(2, 2, 1)
        plt.plot(self.stats['rewards'])
        plt.title('Episode Rewards')
        plt.xlabel('Episode')
        plt.ylabel('Reward')
        
        plt.subplot(2, 2, 2)
        plt.plot(self.stats['similarity'])
        plt.title('Final Similarity')
        plt.xlabel('Episode')
        plt.ylabel('Similarity')
        plt.axhline(y=self.env.sim_threshold, color='r', linestyle='--')
        
        plt.subplot(2, 2, 3)
        plt.plot(self.stats['size_overhead'])
        plt.title('Size Overhead')
        plt.xlabel('Episode')
        plt.ylabel('Size Increase (%)')
        
        plt.subplot(2, 2, 4)
        plt.plot(self.stats['time_overhead'])
        plt.title('Time Overhead')
        plt.xlabel('Episode')
        plt.ylabel('Time Increase (%)')
        
        plt.tight_layout()
        plt.savefig('training_stats.png')
        plt.close()

    # 修改 PPOTrainer 类中的 plot_stats 方法
    def plot_stats(self):
        # 设置Seaborn样式
        sns.set_style("whitegrid")
        sns.set_context("paper", font_scale=1.2)
        
        # 创建DataFrame用于绘图
        stats_df = pd.DataFrame({
            'Episode': range(len(self.stats['rewards'])),
            'Reward': self.stats['rewards'],
            'Similarity': self.stats['similarity'],
            'Size Overhead (%)': [x * 100 for x in self.stats['size_overhead']],
            'Time Overhead (%)': [x * 100 for x in self.stats['time_overhead']]
        })
        
        # 创建图表
        plt.figure(figsize=(12, 10))
        
        # 奖励曲线
        plt.subplot(2, 2, 1)
        sns.lineplot(data=stats_df, x='Episode', y='Reward', color='royalblue')
        plt.title('Episode Rewards', fontsize=14)
        plt.xlabel('Episode', fontsize=12)
        plt.ylabel('Reward', fontsize=12)
        plt.axhline(y=np.mean(stats_df['Reward']), color='r', linestyle='--', alpha=0.7)
        
        # 相似度曲线
        plt.subplot(2, 2, 2)
        sns.lineplot(data=stats_df, x='Episode', y='Similarity', color='forestgreen')
        plt.title('Final Similarity Score', fontsize=14)
        plt.xlabel('Episode', fontsize=12)
        plt.ylabel('Similarity', fontsize=12)
        plt.axhline(y=self.env.sim_threshold, color='r', linestyle='--', label='Threshold')
        plt.legend()
        
        # 大小开销
        plt.subplot(2, 2, 3)
        sns.lineplot(data=stats_df, x='Episode', y='Size Overhead (%)', color='darkorange')
        plt.title('Size Overhead', fontsize=14)
        plt.xlabel('Episode', fontsize=12)
        plt.ylabel('Size Increase (%)', fontsize=12)
        plt.axhline(y=np.mean(stats_df['Size Overhead (%)']), color='r', linestyle='--', alpha=0.7)
        
        # 时间开销
        plt.subplot(2, 2, 4)
        sns.lineplot(data=stats_df, x='Episode', y='Time Overhead (%)', color='purple')
        plt.title('Time Overhead', fontsize=14)
        plt.xlabel('Episode', fontsize=12)
        plt.ylabel('Time Increase (%)', fontsize=12)
        plt.axhline(y=np.mean(stats_df['Time Overhead (%)']), color='r', linestyle='--', alpha=0.7)
        
        plt.tight_layout()
        plt.savefig('training_stats.pdf', dpi=300, bbox_inches='tight')
        plt.savefig('training_stats.png', dpi=300, bbox_inches='tight')
        plt.close()
# ===================== 主训练循环 =====================
def main():
    import argparse
    
    # 解析命令行参数
    parser = argparse.ArgumentParser(description='ReinObf Training Script')
    parser.add_argument('--ll_file', type=str, required=True,
                       help='Path to the LLVM IR file')
    parser.add_argument('--target_func', type=str, required=True,
                       help='Target function name')
    parser.add_argument('--model', type=str, required=True,
                       choices=['bindiff', 'jtrans', 'clap', 'gemini'],
                       help='Model name: bindiff, jtrans, clap, or gemini')
    
    args = parser.parse_args()
    
    start_time = time.time()
    # 初始化环境和智能体
    ll_orig_file_path = args.ll_file
    target_function = args.target_func
    model_name = args.model

    apis = SimulatedAPIs()

    env = ObfuscationEnv(ll_orig_file_path, target_function, model_name, apis=apis, max_steps=15, sim_threshold=0.5)
    agent = ReinObfAgent()

    # 训练参数
    trainer = PPOTrainer(agent, env, lr=3e-4, batch_size=64)
    
    # 训练循环
    num_episodes = 500
    reward_history = []
    similarity_history = []
    
    # 进度条
    progress_bar = tqdm(range(num_episodes), desc="Training", unit="episode")
    
    for episode in progress_bar:
        # 收集经验 (每次收集1个episode)
        avg_reward, avg_sim = trainer.collect_experience(num_episodes=1)
        reward_history.append(avg_reward)
        similarity_history.append(avg_sim)
        
        # 当经验池足够大时更新策略
        if len(trainer.memory) >= trainer.batch_size:
            policy_loss, value_loss = trainer.train()
            progress_bar.set_postfix({
                'Reward': f'{avg_reward:.2f}',
                'Sim': f'{avg_sim:.4f}',
                'PLoss': f'{policy_loss:.4f}',
                'VLoss': f'{value_loss:.4f}'
            })
        else:
            progress_bar.set_postfix({
                'Reward': f'{avg_reward:.2f}',
                'Sim': f'{avg_sim:.4f}',
                'Memory': f'{len(trainer.memory)}/{trainer.batch_size}'
            })
        
        # 每20个episode清空一次经验池
        if episode % 20 == 0:
            trainer.memory.clear()
    
    # 保存模型和结果
    # 获取当前时间并格式化为字符串
    now = datetime.now().strftime("%Y%m%d_%H%M%S")  # 格式：年月日_时分秒
    output_dir_specify = f"{OUTPUT_DIR}/{Path(env.ll_file_path).name}_{env.func_name}_{env.model_name}"
    Path(output_dir_specify).mkdir(parents=True, exist_ok=True)

    reinobf_name = f"reinobf_agent_{Path(ll_orig_file_path).name}_{target_function}_{model_name}_{now}.pth"
    reinobf_name_path = str(Path(output_dir_specify) / reinobf_name)
    torch.save(agent.state_dict(), reinobf_name_path)
    trainer.plot_stats()

    # 创建Seaborn样式的训练结果图
    sns.set_style("whitegrid")
    sns.set_context("paper", font_scale=1.2)
    
    # 创建DataFrame
    results_df = pd.DataFrame({
        'Episode': range(len(reward_history)),
        'Reward': reward_history,
        'Similarity': similarity_history
    })
    
    # 创建图表
    plt.figure(figsize=(12, 5))
    
    # 奖励曲线
    plt.subplot(1, 2, 1)
    sns.lineplot(data=results_df, x='Episode', y='Reward', color='royalblue')
    plt.title('Average Episode Reward', fontsize=14)
    plt.xlabel('Episode', fontsize=12)
    plt.ylabel('Reward', fontsize=12)
    
    # 添加移动平均线
    results_df['Reward_MA'] = results_df['Reward'].rolling(window=10).mean()
    sns.lineplot(data=results_df, x='Episode', y='Reward_MA', color='red', linestyle='--', 
                 label='10-ep MA')
    plt.legend()
    
    # 相似度曲线
    plt.subplot(1, 2, 2)
    sns.lineplot(data=results_df, x='Episode', y='Similarity', color='forestgreen')
    plt.title('Final Similarity Score', fontsize=14)
    plt.xlabel('Episode', fontsize=12)
    plt.ylabel('Similarity', fontsize=12)
    plt.axhline(y=env.sim_threshold, color='r', linestyle='--', label='Threshold')
    
    # 添加移动平均线
    results_df['Similarity_MA'] = results_df['Similarity'].rolling(window=10).mean()
    sns.lineplot(data=results_df, x='Episode', y='Similarity_MA', color='darkorange', 
                 linestyle='--', label='10-ep MA')
    plt.legend()
    
    plt.tight_layout()
    plt.savefig(f'{output_dir_specify}/training_results.pdf', dpi=300, bbox_inches='tight')
    plt.savefig(f'{output_dir_specify}/training_results.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # 创建性能开销散点图 - 修复版本
    plt.figure(figsize=(8, 6))
    
    # 使用matplotlib的scatter函数而不是seaborn，以便获取mappable对象
    scatter = plt.scatter(
        x=[x * 100 for x in trainer.stats['size_overhead']],
        y=[x * 100 for x in trainer.stats['time_overhead']],
        c=trainer.stats['similarity'],  # 使用c参数而不是hue
        cmap='viridis',
        s=[s * 5 for s in trainer.stats['rewards']],  # 调整大小比例
        alpha=0.7
    )
    
    plt.title('Performance Overhead vs. Effectiveness', fontsize=14)
    plt.xlabel('Size Overhead (%)', fontsize=12)
    plt.ylabel('Time Overhead (%)', fontsize=12)
    
    # 添加颜色条
    cbar = plt.colorbar(scatter)
    cbar.set_label('Similarity')
    
    # 添加图例表示奖励大小
    handles = []
    reward_min = min(trainer.stats['rewards'])
    reward_max = max(trainer.stats['rewards'])
    
    # 创建3个示例大小的图例项
    for reward_val in [reward_min, (reward_min+reward_max)/2, reward_max]:
        handles.append(plt.scatter([], [], s=reward_val*5, c='gray', alpha=0.7, 
                                  label=f'{reward_val:.1f}'))
    
    plt.legend(handles=handles, title='Reward', loc='best')
    
    plt.grid(True, linestyle='--', alpha=0.7)
    plt.savefig(f'{output_dir_specify}/overhead_vs_effectiveness.pdf', dpi=300, bbox_inches='tight')
    plt.savefig(f'{output_dir_specify}/overhead_vs_effectiveness.png', dpi=300, bbox_inches='tight')
    plt.close()

    
    print("\nTraining completed!")
    print(f"Final reward: {reward_history[-1]:.2f}")
    print(f"Final similarity: {similarity_history[-1]:.4f}")
    print("Models and plots saved.")

    end_time = time.time()
    total_time = end_time - start_time
    time_json = {"time_total": total_time}

    with open(f"{output_dir_specify}/time_report.json", "w") as f:
        json.dump(time_json, f)

    print(f"训练完成，总耗时: {total_time:.2f} 秒")

if __name__ == "__main__":
    main()