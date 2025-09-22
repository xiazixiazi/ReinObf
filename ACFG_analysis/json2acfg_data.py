import json
import torch
from torch_geometric.data import Data

def load_function_data(json_path):
    # 加载JSON文件
    with open(json_path, 'r') as f:
        data = json.load(f)
    
    graphs = []
    
    for func in data['functions']:
        # 1. 创建节点特征矩阵
        node_features = []
        block_names = list(func['blocks'].keys())
        name_to_idx = {name: idx for idx, name in enumerate(block_names)}
        
        for block_name in block_names:
            block = func['blocks'][block_name]
            # 按指定顺序提取特征
            features = [
                block['num_strings'],
                block['num_constants'],
                block['num_transfers'],
                block['num_calls'],
                block['num_instructions'],
                block['num_arithmetic'],
                block['betweenness'],
                block['closeness'],
                block['norm_dominance'],
                block['norm_loop_depth']
            ]
            node_features.append(features)
        
        x = torch.tensor(node_features, dtype=torch.float)
        
        # 2. 创建边索引
        edge_list = []
        for edge in func['edges']:
            src = name_to_idx[edge['source']]
            tgt = name_to_idx[edge['target']]
            edge_list.append([src, tgt])
        
        edge_index = torch.tensor(edge_list, dtype=torch.long).t().contiguous()
        
        # 3. 创建累计成本（示例值，实际应用中需要真实数据）
        cumulative_cost = torch.tensor([0.0, 0.0], dtype=torch.float)
        
        # 4. 创建Data对象
        graph_data = Data(
            x=x,
            edge_index=edge_index,
            cumulative_cost=cumulative_cost
        )
        
        # 添加元数据
        graph_data.func_name = func['function_name']
        graph_data.block_names = block_names
        
        graphs.append(graph_data)
    
    return graphs

# 使用示例
if __name__ == "__main__":
    json_file = "/home/test/my_lib/key_bb_adversary/ReinObf/output_dir/acfg_json_dir/prime_named.ll.feather.json"
    function_graphs = load_function_data(json_file)
    
    for i, graph in enumerate(function_graphs):
        print(f"\nFunction {i+1}: {graph.func_name}")
        print(f"Node features shape: {graph.x.shape}")
        print(f"Edge index shape: {graph.edge_index.shape}")
        print(f"Block names: {graph.block_names}")
        print(f"Cumulative cost: {graph.cumulative_cost}")