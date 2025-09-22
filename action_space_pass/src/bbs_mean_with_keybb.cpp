#include "llvm/Pass.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Support/raw_ostream.h"
#include <vector>
#include "llvm/IR/NoFolder.h"
#include "llvm/Support/CommandLine.h"
#include "Utils.h"
using namespace llvm;
//  cl::opt<std::string> key_block("key_block", cl::init("abcd"), cl::desc("Split <split_bb_name>  BB"));
//  cl::opt<std::string> func_name("func_name", cl::init("abcd"), cl::desc("Split <split_bb_name>  BB"));
extern cl::opt<std::string> key_block;
extern cl::opt<std::string> func_name;

namespace{
GlobalVariable* getOrCreateDummyGlobal(Module* M) {
    const std::string name = "dummy_global_obfuscator";
    if (GlobalVariable* gv = M->getGlobalVariable(name, true)) {
        return gv;
    }
    
    // 创建新的全局变量
    LLVMContext& context = M->getContext();
    GlobalVariable* gv = new GlobalVariable(
        *M,
        Type::getInt32Ty(context),
        false,  // 不是常量
        GlobalValue::InternalLinkage,
        ConstantInt::get(Type::getInt32Ty(context), 0),
        name
    );
    gv->setUnnamedAddr(GlobalValue::UnnamedAddr::None);
    gv->setAlignment(MaybeAlign(4));
    return gv;
    }
}

static void insertVolatileGarbage(IRBuilder<>& builder, GlobalVariable* dummyGlobal){
    LLVMContext& context = builder.getContext();
    
    // 1. 创建随机常量
    Value* const1 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    Value* const2 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    
    // 2. 创建算术运算
    Value* add = builder.CreateAdd(const1, const2, "obfuscated_add");
    
    // 3. 创建volatile存储（关键防优化步骤）
    builder.CreateStore(add, dummyGlobal, true);  // true = volatile
    
    // // 4. 创建volatile加载
    // LoadInst* load = builder.CreateLoad(Type::getInt32Ty(context), dummyGlobal, "obfuscated_load");
    // load->setVolatile(true);
    
    // // 5. 创建依赖的算术运算
    // Value* const3 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    // Value* sub = builder.CreateSub(load, const3, "obfuscated_sub");
    
    // // 6. 关键改进：将最终结果存回全局变量
    // builder.CreateStore(sub, dummyGlobal, true);  // 确保结果被使用
}

static bool processBasicBlock(BasicBlock &BB) {
    if (BB.size() == 1 && BB.getTerminator() != nullptr) 
        return false;

    bool modified = false;
    IRBuilder<> builder(&BB);
    Module* M = BB.getModule();
    
    // 获取或创建防优化的全局变量
    GlobalVariable* dummyGlobal = getOrCreateDummyGlobal(M);
    
    // 收集有效的插入点
    std::vector<Instruction*> insertionPoints;
    for (Instruction &I : BB) {
        if (!isa<PHINode>(I) && !I.isTerminator()) {
            insertionPoints.push_back(&I);
        }
    }

    // 随机决定插入垃圾指令的数量
    // int insertCount = rand() % (insertionPoints.size() / 5 + 1);
    int insertCount=1;
    for (int i = 0; i < insertCount; i++) {
        if (insertionPoints.empty()) break;
        
        int idx = rand() % insertionPoints.size();
        Instruction* insertBefore = insertionPoints[idx];
        insertionPoints.erase(insertionPoints.begin() + idx);
        
        builder.SetInsertPoint(insertBefore);
        insertVolatileGarbage(builder, dummyGlobal);  // 使用防优化版本
        // outs()<<"quanjubiasnliang"<<"\n";
        modified = true;
    }

    // 确保至少插入两条防优化的垃圾指令
    if (!modified) {
        if (Instruction* term = BB.getTerminator()) {
            builder.SetInsertPoint(term);
        } else {
            builder.SetInsertPoint(&BB);
        }

        insertVolatileGarbage(builder, dummyGlobal);
        // insertVolatileGarbage(builder, dummyGlobal);
        modified = true;
    }
    
    return modified;
}


namespace {
class ObfuscatePass : public FunctionPass {
public:
    static char ID;
    ObfuscatePass() : FunctionPass(ID) {}

    // 插入随机算术指令
    void insertRandomOperations(BasicBlock *BB);

    bool runOnFunction(Function &F) override {
        if (F.getName()!=func_name){
            return false;
        }
        fixStack(F);
        fixStack(F);
        bool Changed = false;
        std::vector<BasicBlock*> Blocks;
        
        // 收集所有基本块（避免迭代时修改）
        for (BasicBlock &BB : F) {
            Blocks.push_back(&BB);
        }

        for (BasicBlock *BB : Blocks) {
            // 跳过特殊块（入口、包含PHI节点、异常处理等）
            // if (BB->isEntryBlock() || isa<PHINode>(BB->begin()) || 
            //     (BB->getTerminator() && BB->getTerminator()->isExceptional())) {
            //     continue;
            // }
            if(BB->getName()!=key_block){
                continue;
            }
            // 计算有效指令数（跳过终结指令、元数据等）
            int InstructionCount = 0;
            for (Instruction &I : *BB) {
                if (!I.isTerminator() && !I.isEHPad() && 
                    !I.getType()->isVoidTy() && !I.getMetadata("dbg")) {
                    InstructionCount++;
                }
            }
            
            // 至少需要2条有效指令才能拆分
            if (InstructionCount < 2) continue;
            
            // 寻找拆分点（中间位置）
            int SplitIndex = InstructionCount / 2;
            Instruction *SplitPoint = nullptr;
            int Count = 0;
            
            for (Instruction &I : *BB) {
                // 跳过非有效指令
                if (I.isTerminator() || I.isEHPad() || 
                    I.getType()->isVoidTy() || I.getMetadata("dbg")) {
                    continue;
                }
                
                if (Count == SplitIndex) {
                    SplitPoint = &I;
                    break;
                }
                Count++;
            }
            
            if (!SplitPoint) continue;
            
            // 保存原始后继信息（用于后续恢复）
            Instruction *OldTerm = BB->getTerminator();
            std::vector<BasicBlock*> OldTargets;
            if (OldTerm) {
                for (unsigned i = 0; i < OldTerm->getNumSuccessors(); i++) {
                    OldTargets.push_back(OldTerm->getSuccessor(i));
                }
            }
            
            // 拆分基本块
            BasicBlock *NewBB = SplitBlock(BB, SplitPoint);
            NewBB->setName("split_" + BB->getName());
            
            // 创建额外混淆块
            BasicBlock *ExtraBB = BasicBlock::Create(
                F.getContext(), 
                "extraBB_mean", 
                &F, 
                NewBB
            );
            
            // 构建额外块（无害操作+跳转）
            IRBuilder<NoFolder> ExtraBuilder(ExtraBB);
            Value *Dummy = ExtraBuilder.CreateAdd(
                ExtraBuilder.getInt32(1), 
                ExtraBuilder.getInt32(1)
            );
            ExtraBuilder.CreateBr(NewBB);  // 跳转回主路径
            (void)Dummy;

            processBasicBlock(*ExtraBB);
            

            // 准备在BB末尾插入条件分支
            IRBuilder<NoFolder> Builder(BB);
            
            // 移除SplitBlock自动添加的无条件分支
            if (BranchInst *Br = dyn_cast<BranchInst>(BB->getTerminator())) {
                Br->eraseFromParent();
            }
            
            // 创建不透明谓词：x*x >= 0 (总是真)
            Value *X = Builder.getInt32(2); // 任意值
            Value *XSq = Builder.CreateMul(X, X);
            Value *Cmp = Builder.CreateICmpSGE(XSq, Builder.getInt32(0));
            
            // 插入条件分支指令
            Builder.CreateCondBr(Cmp, NewBB, ExtraBB);
            
            // 保留NewBB中的终结指令（它指向原始后继）
            // 不需要修改NewBB，它已经包含正确的终结指令
            
            Changed = true;
            break;
        }

        if(Changed==false ){
            for (BasicBlock* BB:Blocks){
                if(BB->getName()==key_block){
                    //insert two  inst;
                    // IRBuilder<NoFolder> Builder(BB);
                    // Value *Dummy = Builder.CreateAdd(
                    //     Builder.getInt32(1), 
                    //     Builder.getInt32(1)
                    // );
                    // (void)Dummy;
                    // insertRandomOperations(BB);
                    // processBasicBlock(*BB);

                    IRBuilder<> builder(BB);
                    Module* M = BB->getModule();

                    if (Instruction* terminator = BB->getTerminator()) {
                        builder.SetInsertPoint(terminator);
                        // 获取或创建防优化的全局变量
                        GlobalVariable* dummyGlobal = getOrCreateDummyGlobal(M);
                        insertVolatileGarbage(builder, dummyGlobal);
                    }
                    // outs()<<BB->getName()<<"\n";
                }
            }
            // Changed=true;

        }

        return Changed;
    }
};

} // namespace


// 插入随机算术指令的实现
void ObfuscatePass::insertRandomOperations(BasicBlock *BB) {
    LLVMContext &Context = BB->getContext();
    IRBuilder<NoFolder> Builder(Context);
    
    // 设置插入点：在基本块的终止指令前插入
    if (Instruction *Term = BB->getTerminator()) {
        Builder.SetInsertPoint(Term);
    } else {
        // 如果没有终止指令，插入在基本块末尾
        Builder.SetInsertPoint(BB);
    }
    
    // 创建随机数生成器
    std::srand(std::time(0));
    
    // 创建32位整数类型
    Type *Int32Ty = Type::getInt32Ty(Context);
    
    // 创建三个随机常量
    Value *RandomConst1 = ConstantInt::get(Int32Ty, std::rand() % 100 + 1); // 避免0值
    Value *RandomConst2 = ConstantInt::get(Int32Ty, std::rand() % 100 + 1);
    Value *RandomConst3 = ConstantInt::get(Int32Ty, std::rand() % 100 + 1);
    
    // 随机选择操作类型
    int opType = std::rand() % 6;
    
    // 生成三条连续的算术运算指令（使用局部变量）
    Value *Temp1 = nullptr;
    Value *Temp2 = nullptr;
    Value *Temp3 = nullptr;
    
    switch (opType) {
        case 0: // 加法系列
            Temp1 = Builder.CreateAdd(RandomConst1, RandomConst2, "rand_add1");
            Temp2 = Builder.CreateAdd(Temp1, RandomConst3, "rand_add2");
            Temp3 = Builder.CreateSub(Temp2, RandomConst1, "rand_sub");
            break;
        case 1: // 减法系列
            Temp1 = Builder.CreateSub(RandomConst1, RandomConst2, "rand_sub1");
            Temp2 = Builder.CreateSub(Temp1, RandomConst3, "rand_sub2");
            Temp3 = Builder.CreateAdd(Temp2, RandomConst2, "rand_add");
            break;
        case 2: // 乘法系列
            Temp1 = Builder.CreateMul(RandomConst1, RandomConst2, "rand_mul1");
            Temp2 = Builder.CreateMul(Temp1, RandomConst3, "rand_mul2");
            Temp3 = Builder.CreateUDiv(Temp2, RandomConst1, "rand_div");
            break;
        case 3: // 与操作系列
            Temp1 = Builder.CreateAnd(RandomConst1, RandomConst2, "rand_and1");
            Temp2 = Builder.CreateAnd(Temp1, RandomConst3, "rand_and2");
            Temp3 = Builder.CreateOr(Temp2, RandomConst1, "rand_or");
            break;
        case 4: // 或操作系列
            Temp1 = Builder.CreateOr(RandomConst1, RandomConst2, "rand_or1");
            Temp2 = Builder.CreateOr(Temp1, RandomConst3, "rand_or2");
            Temp3 = Builder.CreateXor(Temp2, RandomConst1, "rand_xor");
            break;
        case 5: // 异或系列
            Temp1 = Builder.CreateXor(RandomConst1, RandomConst2, "rand_xor1");
            Temp2 = Builder.CreateXor(Temp1, RandomConst3, "rand_xor2");
            Temp3 = Builder.CreateAnd(Temp2, RandomConst1, "rand_and");
            break;
    }
    
    // 最后一条指令的结果未被使用（死代码），但会保留在基本块中
}


// bool processBasicBlock(BasicBlock &BB) {
//     if (BB.size() == 1 && BB.getTerminator() != nullptr) 
//         return false;

//     bool modified = false;
//     IRBuilder<> builder(&BB);
//     Module* M = BB.getModule();
    
//     // 获取或创建防优化的全局变量
//     GlobalVariable* dummyGlobal = getOrCreateDummyGlobal(M);
    
//     // 收集有效的插入点
//     std::vector<Instruction*> insertionPoints;
//     for (Instruction &I : BB) {
//         if (!isa<PHINode>(I) && !I.isTerminator()) {
//             insertionPoints.push_back(&I);
//         }
//     }

//     // 随机决定插入垃圾指令的数量
//     int insertCount = rand() % (insertionPoints.size() / 5 + 1);
    
//     for (int i = 0; i < insertCount; i++) {
//         if (insertionPoints.empty()) break;
        
//         int idx = rand() % insertionPoints.size();
//         Instruction* insertBefore = insertionPoints[idx];
//         insertionPoints.erase(insertionPoints.begin() + idx);
        
//         builder.SetInsertPoint(insertBefore);
//         insertVolatileGarbage(builder, dummyGlobal);  // 使用防优化版本
//         outs()<<"quanjubiasnliang"<<"\n";
//         modified = true;
//     }
    
//     // 确保至少插入两条防优化的垃圾指令
//     if (!modified) {
//         if (Instruction* term = BB.getTerminator()) {
//             builder.SetInsertPoint(term);
//         } else {
//             builder.SetInsertPoint(&BB);
//         }
        
//         // insertVolatileGarbage(builder, dummyGlobal);
//         insertVolatileGarbage(builder, dummyGlobal);
//         modified = true;
//     }
    
//     return modified;
// }

// // 获取或创建防优化的全局变量
// GlobalVariable* getOrCreateDummyGlobal(Module* M) {
//     const std::string name = "dummy_global_obfuscator";
//     if (GlobalVariable* gv = M->getGlobalVariable(name, true)) {
//         return gv;
//     }
    
//     // 创建新的全局变量
//     LLVMContext& context = M->getContext();
//     GlobalVariable* gv = new GlobalVariable(
//         *M,
//         Type::getInt32Ty(context),
//         false,  // 不是常量
//         GlobalValue::InternalLinkage,
//         ConstantInt::get(Type::getInt32Ty(context), 0),
//         name
//     );
//     gv->setUnnamedAddr(GlobalValue::UnnamedAddr::None);
//     gv->setAlignment(MaybeAlign(4));
//     return gv;
// }

// // 插入防优化的垃圾指令
// void insertVolatileGarbage(IRBuilder<>& builder, GlobalVariable* dummyGlobal) {
//     LLVMContext& context = builder.getContext();
    
//     // 1. 创建随机常量
//     Value* const1 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
//     Value* const2 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    
//     // 2. 创建算术运算
//     Value* add = builder.CreateAdd(const1, const2, "obfuscated_add");
    
//     // 3. 创建volatile存储（关键防优化步骤）
//     builder.CreateStore(add, dummyGlobal, true);  // true = volatile
    
//     // 4. 创建volatile加载
//     LoadInst* load = builder.CreateLoad(Type::getInt32Ty(context), dummyGlobal, "obfuscated_load");
//     load->setVolatile(true);
    
//     // 5. 创建依赖的算术运算
//     Value* const3 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
//     Value* sub = builder.CreateSub(load, const3, "obfuscated_sub");
    
//     // 6. 关键改进：将最终结果存回全局变量
//     builder.CreateStore(sub, dummyGlobal, true);  // 确保结果被使用
// }



char ObfuscatePass::ID = 0;
static RegisterPass<ObfuscatePass> X(
    "bbs_mean", 
    "Basic Block Obfuscation Pass"
);