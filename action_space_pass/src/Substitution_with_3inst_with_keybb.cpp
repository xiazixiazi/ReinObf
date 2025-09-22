#include "llvm/IR/Function.h"
#include "llvm/Pass.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/IR/Instructions.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/IR/IRBuilder.h"  // 添加IRBuilder头文件
#include "Utils.h"
#include <vector>
#include <cstdlib>
#include <ctime>
#include "llvm/IR/NoFolder.h"
using namespace llvm;
using std::vector;

#define NUMBER_ADD_SUBST 4
#define NUMBER_SUB_SUBST 3
#define NUMBER_AND_SUBST 2
#define NUMBER_OR_SUBST 2
#define NUMBER_XOR_SUBST 2

// 混淆次数，混淆次数越多混淆结果越复杂
static cl::opt<int> ObfuTime("sub_loop_with_inst", cl::init(1), cl::desc("Obfuscate a function <obfu_time> time(s)."));
extern cl::opt<std::string> key_block;
extern cl::opt<std::string> func_name;


bool processBasicBlock(BasicBlock &BB);
GlobalVariable* getOrCreateDummyGlobal(Module* M);
void insertVolatileGarbage(IRBuilder<>& builder, GlobalVariable* dummyGlobal);
namespace{

    class Substitution : public FunctionPass {
        public:
            static char ID;
            Substitution() : FunctionPass(ID) {
                srand(time(NULL));
            }

            bool runOnFunction(Function &F);

            bool substitute(BinaryOperator *BI);

            // 插入随机算术指令
            void insertRandomOperations(BasicBlock *BB);

            // 替换 Add 指令
            void substituteAdd(BinaryOperator *BI);
            // 加法替换：a = b + c -> a = b - (-c)
            void addNeg(BinaryOperator *BI);
            // 加法替换：a = b + c -> a = -(-b + (-c))
            void addDoubleNeg(BinaryOperator *BI);
            // 加法替换：a = b + c -> r = rand (); a = b + r; a = a + c; a = a - r
            void addRand(BinaryOperator *BI);
            // 加法替换：a = b + c -> r = rand (); a = b - r; a = a + b; a = a + r
            void addRand2(BinaryOperator *BI);

            // 替换 Sub 指令
            void substituteSub(BinaryOperator *BI);
            // 减法替换：a = b - c -> a = b + (-c)
            void subNeg(BinaryOperator *BI);
            // 减法替换：a = b - c -> r = rand (); a = b + r; a = a - c; a = a - r
            void subRand(BinaryOperator *BI);
            // 减法替换：a = b - c -> a = b - r; a = a - c; a = a + r
            void subRand2(BinaryOperator *BI);

            // 替换 And 指令
            void substituteAnd(BinaryOperator *BI);
            // 与替换：a = b & c -> a = (b ^ ~c) & b
            void andSubstitute(BinaryOperator *BI);
            // 与替换：a = b & c -> a = ~(~b | ~c) & (r | ~r)
            void andSubstituteRand(BinaryOperator *BI);
            
            // 替换 Or 指令
            void substituteOr(BinaryOperator *BI);
            // 或替换：a = b | c -> a = (b & c) | (b ^ c)
            void orSubstitute(BinaryOperator *BI);
            // 或替换：a = b | c -> a = ~(~b & ~c) & (r | ~r)
            void orSubstituteRand(BinaryOperator *BI);

            // 替换 Xor 指令
            void substituteXor(BinaryOperator *BI);
            // 异或替换：a = b ^ c -> a = ~b & c | b & ~c
            void xorSubstitute(BinaryOperator *BI);
            // 异或替换：a = b ^ c -> (b ^ r) ^ (c ^ r) <=> (~b & r | b & ~r) ^ (~c & r | c & ~r)
            void xorSubstituteRand(BinaryOperator *BI);
    };
}

bool Substitution::runOnFunction(Function &F){
    if (F.getName()!=func_name){
        return false;
    }
    bool modify=false;
    for(int i = 0;i < ObfuTime;i ++){
        for(BasicBlock &BB : F){
            if(BB.getName()==key_block){
                // outs()<<BB.getName()<<"\n";
                vector<Instruction*> origInst;
                bool hasBinary = false;  // 标记是否存在二元操作指令
                for(Instruction &I : BB){
                    origInst.push_back(&I);
                    if(isa<BinaryOperator>(&I)){
                        hasBinary = true;
                        // outs()<<I<<"\n";
                    }
                }

                // 如果没有二元操作指令，插入随机算术指令
                if (!hasBinary) {
                    // insertRandomOperations(&BB);
                    processBasicBlock(BB);
                    modify=true;
                } 
                // 否则正常进行等价替换
                else {
                    for(Instruction *I : origInst){
                        if(isa<BinaryOperator>(I)){
                            BinaryOperator *BI = cast<BinaryOperator>(I);
                            modify=substitute(BI);
                        }
                    }
                }
                break;
            }
        }
    }
    if( ! modify){
        for(BasicBlock &BB : F){
            if(BB.getName()==key_block){
                // insertRandomOperations(&BB);
                processBasicBlock(BB);
            }
        }

    }
    return true;
}

// 插入随机算术指令的实现
void Substitution::insertRandomOperations(BasicBlock *BB) {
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

bool Substitution::substitute(BinaryOperator *BI){
    bool flag = true;
    switch (BI->getOpcode()) {
        case BinaryOperator::Add:
            substituteAdd(BI);
            break;
        case BinaryOperator::Sub:
            substituteSub(BI);
            break;
        case BinaryOperator::And:
            substituteAnd(BI);
            break;
        case BinaryOperator::Or:
            substituteOr(BI);
            break;
        case BinaryOperator::Xor:
            substituteXor(BI);
            break;
        default:
            flag = false;
            break;
    }
    if(flag){
        BI->eraseFromParent();
    }
    return flag;
}


void Substitution::substituteAdd(BinaryOperator *BI){
    int choice = rand() % NUMBER_ADD_SUBST;
    switch (choice) {
        case 0:
            addNeg(BI);
            break;
        case 1:
            addDoubleNeg(BI);
            break;
        case 2:
            addRand(BI);
            break;
        case 3:
            addRand2(BI);
            break;
        default:
            break;
    }
}

void Substitution::addNeg(BinaryOperator *BI){
    BinaryOperator *op;
    op = BinaryOperator::CreateNeg(BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateSub(BI->getOperand(0), op, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::addDoubleNeg(BinaryOperator *BI){
    BinaryOperator *op, *op1, *op2;
    op1 = BinaryOperator::CreateNeg(BI->getOperand(0), "", BI);
    op2 = BinaryOperator::CreateNeg(BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateAdd(op1, op2, "", BI);
    op = BinaryOperator::CreateNeg(op, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::addRand(BinaryOperator *BI){
    ConstantInt *r = (ConstantInt*)CONST(BI->getType(), rand());
    BinaryOperator *op, *op1, *op2;
    op = BinaryOperator::CreateAdd(BI->getOperand(0), r, "", BI);
    op = BinaryOperator::CreateAdd(op, BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateSub(op, r, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::addRand2(BinaryOperator *BI){
    ConstantInt *r = (ConstantInt*)CONST(BI->getType(), rand());
    BinaryOperator *op, *op1, *op2;
    op = BinaryOperator::CreateSub(BI->getOperand(0), r, "", BI);
    op = BinaryOperator::CreateAdd(op, BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateAdd(op, r, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::substituteSub(BinaryOperator *BI){
    int choice = rand() % NUMBER_SUB_SUBST;
    switch (choice) {
        case 0:
            subNeg(BI);
            break;
        case 1:
            subRand(BI);
            break;
        case 2:
            subRand2(BI);
            break;
        default:
            break;
    }
}

void Substitution::subNeg(BinaryOperator *BI){
    BinaryOperator *op;
    op = BinaryOperator::CreateNeg(BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateAdd(BI->getOperand(0), op, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::subRand(BinaryOperator *BI){
    ConstantInt *r = (ConstantInt*)CONST(BI->getType(), rand());
    BinaryOperator *op, *op1, *op2;
    op = BinaryOperator::CreateAdd(BI->getOperand(0), r, "", BI);
    op = BinaryOperator::CreateSub(op, BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateSub(op, r, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::subRand2(BinaryOperator *BI){
    ConstantInt *r = (ConstantInt*)CONST(BI->getType(), rand());
    BinaryOperator *op, *op1, *op2;
    op = BinaryOperator::CreateSub(BI->getOperand(0), r, "", BI);
    op = BinaryOperator::CreateSub(op, BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateAdd(op, r, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::substituteXor(BinaryOperator *BI){
    int choice = rand() % NUMBER_XOR_SUBST;
    switch (choice) {
        case 0:
            xorSubstitute(BI);
            break;
        case 1:
            xorSubstituteRand(BI);
            break;
        default:
            break;
    }
}

void Substitution::xorSubstitute(BinaryOperator *BI){
    BinaryOperator *op, *op1, *op2, *op3;
    op1 = BinaryOperator::CreateNot(BI->getOperand(0), "", BI);
    op1 = BinaryOperator::CreateAnd(op1, BI->getOperand(1), "", BI);
    op2 = BinaryOperator::CreateNot(BI->getOperand(1), "", BI);
    op2 = BinaryOperator::CreateAnd(BI->getOperand(0), op2, "", BI);
    op = BinaryOperator::CreateOr(op1, op2, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::xorSubstituteRand(BinaryOperator *BI){
    ConstantInt *r = (ConstantInt*)CONST(BI->getType(), rand());
    BinaryOperator *op, *op1, *op2, *op3;
    op1 = BinaryOperator::CreateNot(BI->getOperand(0), "", BI);
    op1 = BinaryOperator::CreateAnd(op1, r, "", BI);
    op2 = BinaryOperator::CreateNot(r, "", BI);
    op2 = BinaryOperator::CreateAnd(BI->getOperand(0), op2, "", BI);
    op = BinaryOperator::CreateOr(op1, op2, "", BI);
    op1 = BinaryOperator::CreateNot(BI->getOperand(1), "", BI);
    op1 = BinaryOperator::CreateAnd(op1, r, "", BI);
    op2 = BinaryOperator::CreateNot(r, "", BI);
    op2 = BinaryOperator::CreateAnd(BI->getOperand(1), op2, "", BI);
    op3 = BinaryOperator::CreateOr(op1, op2, "", BI);
    op = BinaryOperator::CreateXor(op, op3, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::substituteAnd(BinaryOperator *BI){
    int choice = rand() % NUMBER_AND_SUBST;
    switch (choice) {
        case 0:
            andSubstitute(BI);
            break;
        case 1:
            andSubstituteRand(BI);
            break;
        default:
            break;
    }
}

void Substitution::andSubstitute(BinaryOperator *BI){
    BinaryOperator *op;
    op = BinaryOperator::CreateNot(BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateXor(BI->getOperand(0), op, "", BI);
    op = BinaryOperator::CreateAnd(op, BI->getOperand(0), "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::andSubstituteRand(BinaryOperator *BI){
    ConstantInt *r = (ConstantInt*)CONST(BI->getType(), rand());
    BinaryOperator *op, *op1;
    op = BinaryOperator::CreateNot(BI->getOperand(0), "", BI);
    op1 = BinaryOperator::CreateNot(BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateOr(op, op1, "", BI);
    op = BinaryOperator::CreateNot(op, "", BI);
    op1 = BinaryOperator::CreateNot(r, "", BI);
    op1 = BinaryOperator::CreateOr(r, op1, "", BI);
    op = BinaryOperator::CreateAnd(op, op1, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::substituteOr(BinaryOperator *BI){
    int choice = rand() % NUMBER_OR_SUBST;
    switch (choice) {
        case 0:
            orSubstitute(BI);
            break;
        case 1:
            orSubstituteRand(BI);
            break;
        default:
            break;
    }
}

void Substitution::orSubstitute(BinaryOperator *BI){
    BinaryOperator *op, *op1;
    op = BinaryOperator::CreateAnd(BI->getOperand(0), BI->getOperand(1), "", BI);
    op1 = BinaryOperator::CreateXor(BI->getOperand(0), BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateOr(op, op1, "", BI);
    BI->replaceAllUsesWith(op);
}

void Substitution::orSubstituteRand(BinaryOperator *BI){
    ConstantInt *r = (ConstantInt*)CONST(BI->getType(), rand());
    BinaryOperator *op, *op1;
    op = BinaryOperator::CreateNot(BI->getOperand(0), "", BI);
    op1 = BinaryOperator::CreateNot(BI->getOperand(1), "", BI);
    op = BinaryOperator::CreateAnd(op, op1, "", BI);
    op = BinaryOperator::CreateNot(op, "", BI);
    op1 = BinaryOperator::CreateNot(r, "", BI);
    op1 = BinaryOperator::CreateOr(r, op1, "", BI);
    op = BinaryOperator::CreateAnd(op, op1, "", BI);
    BI->replaceAllUsesWith(op);
}


bool processBasicBlock(BasicBlock &BB) {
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
        outs()<<"quanjubiasnliang"<<"\n";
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

// 获取或创建防优化的全局变量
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

// 插入防优化的垃圾指令
void insertVolatileGarbage(IRBuilder<>& builder, GlobalVariable* dummyGlobal) {
    LLVMContext& context = builder.getContext();
    
    // 1. 创建随机常量
    Value* const1 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    Value* const2 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    
    // 2. 创建算术运算
    Value* add = builder.CreateAdd(const1, const2, "obfuscated_add");
    
    // 3. 创建volatile存储（关键防优化步骤）
    builder.CreateStore(add, dummyGlobal, true);  // true = volatile
    
    // 4. 创建volatile加载
    LoadInst* load = builder.CreateLoad(Type::getInt32Ty(context), dummyGlobal, "obfuscated_load");
    load->setVolatile(true);
    
    // 5. 创建依赖的算术运算
    Value* const3 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    Value* sub = builder.CreateSub(load, const3, "obfuscated_sub");
    
    // 6. 关键改进：将最终结果存回全局变量
    builder.CreateStore(sub, dummyGlobal, true);  // 确保结果被使用
}


char Substitution::ID = 0;
static RegisterPass<Substitution> X("sub_with_inst", "Replace a binary instruction with equivalent instructions.");