#include "llvm/Pass.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/IR/CFG.h"
#include "llvm/Support/CommandLine.h"
#include "Utils.h"
using namespace llvm;

extern cl::opt<std::string> key_block;
extern cl::opt<std::string> func_name;

namespace {

class InsertExtraBBPass : public FunctionPass {
public:
    static char ID;
    InsertExtraBBPass() : FunctionPass(ID) {}

    bool runOnFunction(Function &F) override {
        bool modified = false;
        if (F.getName()!=func_name){
            return false;
        }
        
        fixStack(F);
        fixStack(F);
        // 先收集所有原始基本块，避免处理新插入的块
        SmallVector<BasicBlock*, 32> originalBlocks;
        for (auto &BB : F) {
            originalBlocks.push_back(&BB);
        }
        
        for (auto *BB : originalBlocks) {
            if(BB->getName()==key_block){
                // 跳过可能已删除的块
                if (!BB || BB->getParent() != &F) continue;
                
                // 检查当前基本块是否有后继
                if (BB->getTerminator()->getNumSuccessors() > 0) {
                    modified |= processBlockWithSuccessor(*BB);
                } else {
                    // 没有后继则检查有没有前驱
                    if (!BB->hasNPredecessors(0)) {
                        modified |= processBlockWithPredecessors(*BB);
                    }
                }
                break;
            }
        }
        return modified;
    }

private:
    bool processBlockWithSuccessor(BasicBlock &BB) {
        // 只处理第一个后继
        if (BB.getTerminator()->getNumSuccessors() == 0) return false;
        
        BasicBlock *originalSucc = BB.getTerminator()->getSuccessor(0);
        return insertExtraBB(BB, *originalSucc);
    }

    bool processBlockWithPredecessors(BasicBlock &BB) {
        // 只需要添加一个额外块
        if (pred_empty(&BB)) return false;
        
        BasicBlock *pred = *pred_begin(&BB);
        return insertExtraBB(*pred, BB);
    }

    bool insertExtraBB(BasicBlock &srcBlock, BasicBlock &targetBlock) {
        LLVMContext &context = srcBlock.getContext();
        Function *F = srcBlock.getParent();
 
        // 创建分支指令 - 关键修改：总是跳转到目标块
        // 假分支指向新创建的dummy块而不是源块
        BasicBlock *dummyBlock = BasicBlock::Create(context, "dummy_head" + srcBlock.getName(), F,&targetBlock);
        
        // 在dummy块中添加无害指令并跳回目标块
        IRBuilder<> dummyBuilder(dummyBlock);
 
        Value *dummyVar = dummyBuilder.CreateAlloca(dummyBuilder.getInt32Ty(), nullptr, "dummy");
        dummyBuilder.CreateStore(dummyBuilder.getInt32(0), dummyVar);
        
        // 创建不透明谓词 (x*x >= 0)
        Value *x = dummyBuilder.CreateLoad(dummyBuilder.getInt32Ty(), dummyVar, "x");
        Value *square = dummyBuilder.CreateMul(x, x, "square");
        Value *cmp = dummyBuilder.CreateICmpSGE(square, dummyBuilder.getInt32(0), "cmp");

        // 创建新的基本块
        BasicBlock *extraBB = BasicBlock::Create(
            context, 
            "extraBB_head" + srcBlock.getName() + "_" + targetBlock.getName(), 
            F,
            &targetBlock
        );

        dummyBuilder.CreateCondBr(cmp, &targetBlock, extraBB);

        // 设置插入点
        IRBuilder<> builder(extraBB);
        // 生成10条垃圾指令
        for (int i = 0; i < 1; ++i) {
            // Value *load = builder.CreateLoad(builder.getInt32Ty(), dummyVar, "load");
            // Value *op1 = builder.CreateAdd(load, builder.getInt32(i), "add");
            // Value *op2 = builder.CreateSub(op1, builder.getInt32(2 * i), "sub");
            // Value *op3 = builder.CreateMul(op2, builder.getInt32(i + 1), "mul");
            // Value *op4 = builder.CreateAnd(op3, builder.getInt32(0xFFFF), "and");
            // Value *op5 = builder.CreateXor(op4, builder.getInt32(i * 0x1234), "xor");
            // builder.CreateStore(op5, dummyVar);
        }
        builder.CreateBr(&targetBlock);
        
        // 修改源基本块的终止指令
        Instruction *term = srcBlock.getTerminator();
        for (unsigned i = 0; i < term->getNumSuccessors(); ++i) {
            if (term->getSuccessor(i) == &targetBlock) {
                term->setSuccessor(i, dummyBlock);
            }
        }
        
        return true;
    }

    bool insertExtraBB_first_extra_bb_then_branch(BasicBlock &srcBlock, BasicBlock &targetBlock) {
        LLVMContext &context = srcBlock.getContext();
        Function *F = srcBlock.getParent();
        
        // 创建新的基本块
        BasicBlock *extraBB = BasicBlock::Create(
            context, 
            "extraBB_" + srcBlock.getName() + "_" + targetBlock.getName(), 
            F
        );
        
        // 设置插入点
        IRBuilder<> builder(extraBB);
        
        // 生成10条垃圾指令
        Value *dummyVar = builder.CreateAlloca(builder.getInt32Ty(), nullptr, "dummy");
        builder.CreateStore(builder.getInt32(0), dummyVar);
        
        for (int i = 0; i < 1; ++i) {
            Value *load = builder.CreateLoad(builder.getInt32Ty(), dummyVar, "load");
            Value *op1 = builder.CreateAdd(load, builder.getInt32(i), "add");
            Value *op2 = builder.CreateSub(op1, builder.getInt32(2 * i), "sub");
            Value *op3 = builder.CreateMul(op2, builder.getInt32(i + 1), "mul");
            Value *op4 = builder.CreateAnd(op3, builder.getInt32(0xFFFF), "and");
            Value *op5 = builder.CreateXor(op4, builder.getInt32(i * 0x1234), "xor");
            builder.CreateStore(op5, dummyVar);
        }
        
        // 创建不透明谓词 (x*x >= 0)
        Value *x = builder.CreateLoad(builder.getInt32Ty(), dummyVar, "x");
        Value *square = builder.CreateMul(x, x, "square");
        Value *cmp = builder.CreateICmpSGE(square, builder.getInt32(0), "cmp");
        
        // 创建分支指令 - 关键修改：总是跳转到目标块
        // 假分支指向新创建的dummy块而不是源块
        BasicBlock *dummyBlock = BasicBlock::Create(context, "dummy_" + srcBlock.getName(), F);
        builder.CreateCondBr(cmp, &targetBlock, dummyBlock);
        
        // 在dummy块中添加无害指令并跳回目标块
        IRBuilder<> dummyBuilder(dummyBlock);
        dummyBuilder.CreateBr(&targetBlock);
        
        // 修改源基本块的终止指令
        Instruction *term = srcBlock.getTerminator();
        for (unsigned i = 0; i < term->getNumSuccessors(); ++i) {
            if (term->getSuccessor(i) == &targetBlock) {
                term->setSuccessor(i, extraBB);
            }
        }
        
        return true;
    }
};

char InsertExtraBBPass::ID = 0;
static RegisterPass<InsertExtraBBPass> X("insert-extra-bb-t", "Insert Extra Basic Block Pass");

} // namespace