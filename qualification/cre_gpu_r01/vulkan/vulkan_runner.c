/* GPU R01: execute an original bounded IR vecadd SPIR-V shader on a real
 * Vulkan logical device. The device may be Mesa Lavapipe CPU software.
 * This is NOT a guest CUDA/Maxwell driver, silicon-equivalence proof,
 * device isolation boundary or complete CRE policy enforcement.
 */
#define _POSIX_C_SOURCE 200809L
#include <vulkan/vulkan.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VC(expression) do { VkResult _rc=(expression); if(_rc!=VK_SUCCESS){ fprintf(stderr,"VULKAN_FAIL line=%d result=%d\n",__LINE__,_rc); return 1; } } while(0)

struct Buffer {VkBuffer buffer; VkDeviceMemory memory;};

static int memory_type(VkPhysicalDevice physical,uint32_t supported,VkMemoryPropertyFlags needed,uint32_t *chosen){
    VkPhysicalDeviceMemoryProperties prop;vkGetPhysicalDeviceMemoryProperties(physical,&prop);
    for(uint32_t i=0;i<prop.memoryTypeCount;i++)
        if((supported & (1u<<i)) && (prop.memoryTypes[i].propertyFlags & needed)==needed){*chosen=i;return 0;}
    return 1;
}
static int create_buffer(VkPhysicalDevice physical,VkDevice device,VkDeviceSize bytes,struct Buffer *b){
    VkBufferCreateInfo ci={.sType=VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,.size=bytes,.usage=VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,.sharingMode=VK_SHARING_MODE_EXCLUSIVE};
    VC(vkCreateBuffer(device,&ci,NULL,&b->buffer));
    VkMemoryRequirements req;vkGetBufferMemoryRequirements(device,b->buffer,&req);
    uint32_t index=0;
    if(memory_type(physical,req.memoryTypeBits,VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT|VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,&index)){
        fprintf(stderr,"UNSUPPORTED_HOST_VISIBLE_COHERENT_MEMORY\n");return 1;
    }
    VkMemoryAllocateInfo alloc={.sType=VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,.allocationSize=req.size,.memoryTypeIndex=index};
    VC(vkAllocateMemory(device,&alloc,NULL,&b->memory));
    VC(vkBindBufferMemory(device,b->buffer,b->memory,0));
    return 0;
}
static int read_file(const char *path,unsigned char **dst,size_t *size){
    FILE *f=fopen(path,"rb");if(!f){perror(path);return 1;}
    if(fseek(f,0,SEEK_END)){fclose(f);return 1;}
    long n=ftell(f);if(n<=0||n>1048576||fseek(f,0,SEEK_SET)){fclose(f);return 1;}
    unsigned char *buf=malloc((size_t)n);if(!buf){fclose(f);return 1;}
    if(fread(buf,1,(size_t)n,f)!=(size_t)n){free(buf);fclose(f);return 1;}
    fclose(f);*dst=buf;*size=(size_t)n;return 0;
}
static const char *device_type(VkPhysicalDeviceType t){
    switch(t){case VK_PHYSICAL_DEVICE_TYPE_CPU:return "cpu_software";
    case VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU:return "discrete_gpu_reported";
    case VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU:return "integrated_gpu_reported";
    case VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU:return "virtual_gpu_reported";
    default:return "unknown";}
}
int main(int argc,char **argv){
    if(argc!=4){fprintf(stderr,"usage: vulkan_runner <bounded-vecadd-input.bin> <shader.spv> <receipt.json>\n");return 2;}
    unsigned char *input=NULL,*spirv=NULL;size_t input_size=0,spirv_size=0;
    if(read_file(argv[1],&input,&input_size)||read_file(argv[2],&spirv,&spirv_size))return 1;
    if(input_size<12 || spirv_size<20 || (spirv_size%4)!=0 || ((uint32_t*)spirv)[0]!=0x07230203u){fprintf(stderr,"INVALID_INPUT_OR_SPIRV\n");return 1;}
    uint32_t count=0;memcpy(&count,input,4);
    if(count==0||count>4096||input_size!=(size_t)4+(size_t)count*8){fprintf(stderr,"RESOURCE_OR_SHAPE_DENIED\n");return 1;}
    const uint32_t *a=(const uint32_t*)(input+4),*b=a+count;
    VkApplicationInfo ai={.sType=VK_STRUCTURE_TYPE_APPLICATION_INFO,.pApplicationName="CRE GPU R01 Synthetic IR",.apiVersion=VK_API_VERSION_1_1};
    VkInstanceCreateInfo ici={.sType=VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,.pApplicationInfo=&ai};
    VkInstance instance=VK_NULL_HANDLE;VC(vkCreateInstance(&ici,NULL,&instance));
    uint32_t physical_count=0;VC(vkEnumeratePhysicalDevices(instance,&physical_count,NULL));
    if(physical_count==0 || physical_count>32){fprintf(stderr,"NO_BOUNDED_VULKAN_DEVICE\n");return 1;}
    VkPhysicalDevice physicals[32]={0};VC(vkEnumeratePhysicalDevices(instance,&physical_count,physicals));
    VkPhysicalDevice physical=VK_NULL_HANDLE;uint32_t family=0;
    for(uint32_t p=0;p<physical_count && physical==VK_NULL_HANDLE;p++){
        uint32_t qcount=0;vkGetPhysicalDeviceQueueFamilyProperties(physicals[p],&qcount,NULL);
        if(qcount==0||qcount>128)continue;
        VkQueueFamilyProperties *qs=calloc(qcount,sizeof(*qs));
        if(!qs)return 1;
        vkGetPhysicalDeviceQueueFamilyProperties(physicals[p],&qcount,qs);
        for(uint32_t q=0;q<qcount;q++)if((qs[q].queueFlags & VK_QUEUE_COMPUTE_BIT)!=0 && qs[q].queueCount>0){physical=physicals[p];family=q;break;}
        free(qs);
    }
    if(physical==VK_NULL_HANDLE){fprintf(stderr,"NO_VULKAN_COMPUTE_QUEUE\n");return 1;}
    VkPhysicalDeviceProperties props;vkGetPhysicalDeviceProperties(physical,&props);
    float priority=1.0f;
    VkDeviceQueueCreateInfo qci={.sType=VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,.queueFamilyIndex=family,.queueCount=1,.pQueuePriorities=&priority};
    VkDeviceCreateInfo dci={.sType=VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,.queueCreateInfoCount=1,.pQueueCreateInfos=&qci};
    VkDevice device=VK_NULL_HANDLE;VC(vkCreateDevice(physical,&dci,NULL,&device));
    VkQueue queue=VK_NULL_HANDLE;vkGetDeviceQueue(device,family,0,&queue);
    VkDeviceSize bytes=(VkDeviceSize)count*4;
    struct Buffer buffers[3]={0};
    for(int i=0;i<3;i++)if(create_buffer(physical,device,bytes,&buffers[i]))return 1;
    for(int i=0;i<3;i++){
        void *mapped=NULL;VC(vkMapMemory(device,buffers[i].memory,0,bytes,0,&mapped));
        if(i==0)memcpy(mapped,a,(size_t)bytes);
        if(i==1)memcpy(mapped,b,(size_t)bytes);
        if(i==2)memset(mapped,0,(size_t)bytes);
        vkUnmapMemory(device,buffers[i].memory);
    }
    VkDescriptorSetLayoutBinding binding[3]={0};
    for(uint32_t i=0;i<3;i++){binding[i].binding=i;binding[i].descriptorType=VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;binding[i].descriptorCount=1;binding[i].stageFlags=VK_SHADER_STAGE_COMPUTE_BIT;}
    VkDescriptorSetLayoutCreateInfo lsci={.sType=VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,.bindingCount=3,.pBindings=binding};
    VkDescriptorSetLayout dsl=VK_NULL_HANDLE;VC(vkCreateDescriptorSetLayout(device,&lsci,NULL,&dsl));
    VkPushConstantRange pc={.stageFlags=VK_SHADER_STAGE_COMPUTE_BIT,.offset=0,.size=4};
    VkPipelineLayoutCreateInfo plci={.sType=VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,.setLayoutCount=1,.pSetLayouts=&dsl,.pushConstantRangeCount=1,.pPushConstantRanges=&pc};
    VkPipelineLayout layout=VK_NULL_HANDLE;VC(vkCreatePipelineLayout(device,&plci,NULL,&layout));
    VkShaderModuleCreateInfo smci={.sType=VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,.codeSize=spirv_size,.pCode=(uint32_t*)spirv};
    VkShaderModule module=VK_NULL_HANDLE;VC(vkCreateShaderModule(device,&smci,NULL,&module));
    VkPipelineShaderStageCreateInfo stage={.sType=VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,.stage=VK_SHADER_STAGE_COMPUTE_BIT,.module=module,.pName="main"};
    VkComputePipelineCreateInfo cpci={.sType=VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,.stage=stage,.layout=layout};
    VkPipeline pipe=VK_NULL_HANDLE;VC(vkCreateComputePipelines(device,VK_NULL_HANDLE,1,&cpci,NULL,&pipe));
    VkDescriptorPoolSize pool_size={.type=VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,.descriptorCount=3};
    VkDescriptorPoolCreateInfo pool_ci={.sType=VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,.maxSets=1,.poolSizeCount=1,.pPoolSizes=&pool_size};
    VkDescriptorPool pool=VK_NULL_HANDLE;VC(vkCreateDescriptorPool(device,&pool_ci,NULL,&pool));
    VkDescriptorSetAllocateInfo alloc_ci={.sType=VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,.descriptorPool=pool,.descriptorSetCount=1,.pSetLayouts=&dsl};
    VkDescriptorSet set=VK_NULL_HANDLE;VC(vkAllocateDescriptorSets(device,&alloc_ci,&set));
    VkDescriptorBufferInfo infos[3]={0};VkWriteDescriptorSet writes[3]={0};
    for(int i=0;i<3;i++){
        infos[i].buffer=buffers[i].buffer;infos[i].range=bytes;
        writes[i].sType=VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;writes[i].dstSet=set;writes[i].dstBinding=i;
        writes[i].descriptorCount=1;writes[i].descriptorType=VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;writes[i].pBufferInfo=&infos[i];
    }
    vkUpdateDescriptorSets(device,3,writes,0,NULL);
    VkCommandPoolCreateInfo cmd_pool_ci={.sType=VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,.queueFamilyIndex=family};
    VkCommandPool cmd_pool=VK_NULL_HANDLE;VC(vkCreateCommandPool(device,&cmd_pool_ci,NULL,&cmd_pool));
    VkCommandBufferAllocateInfo cmd_alloc={.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,.commandPool=cmd_pool,.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY,.commandBufferCount=1};
    VkCommandBuffer cmd=VK_NULL_HANDLE;VC(vkAllocateCommandBuffers(device,&cmd_alloc,&cmd));
    VkCommandBufferBeginInfo begin={.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT};
    VC(vkBeginCommandBuffer(cmd,&begin));
    vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,pipe);
    vkCmdBindDescriptorSets(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,layout,0,1,&set,0,NULL);
    vkCmdPushConstants(cmd,layout,VK_SHADER_STAGE_COMPUTE_BIT,0,4,&count);
    vkCmdDispatch(cmd,(count+63u)/64u,1,1);
    VC(vkEndCommandBuffer(cmd));
    VkSubmitInfo submit={.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO,.commandBufferCount=1,.pCommandBuffers=&cmd};
    VkFenceCreateInfo fence_ci={.sType=VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    VkFence fence=VK_NULL_HANDLE;VC(vkCreateFence(device,&fence_ci,NULL,&fence));
    VC(vkQueueSubmit(queue,1,&submit,fence));
    VkResult wait=vkWaitForFences(device,1,&fence,VK_TRUE,5000000000ull);
    if(wait!=VK_SUCCESS){fprintf(stderr,"QUEUE_COMPLETION_UNKNOWN_OR_TIMEOUT %d\n",wait);return 1;}
    void *mapped=NULL;VC(vkMapMemory(device,buffers[2].memory,0,bytes,0,&mapped));
    uint32_t *out=(uint32_t*)mapped;unsigned mismatches=0;
    for(uint32_t i=0;i<count;i++)if(out[i]!=(uint32_t)(a[i]+b[i]))mismatches++;
    FILE *receipt=fopen(argv[3],"wb");if(!receipt){perror(argv[3]);return 1;}
    fprintf(receipt,"{\"schema\":\"cre.gpu.host-vulkan/1\",\"source\":\"synthetic-semantic-ir\",\"backend\":\"vulkan\",\"device_name\":\"");
    for(const char *s=props.deviceName;*s;s++)if((*s>='a'&&*s<='z')||(*s>='A'&&*s<='Z')||(*s>='0'&&*s<='9')||*s==' '||*s=='-'||*s=='_')fputc(*s,receipt);
    fprintf(receipt,"\",\"device_type\":\"%s\",\"reported_vendor_id\":%u,\"reported_device_id\":%u,\"count\":%u,\"mismatches\":%u,\"host_device_execution_observed\":true,\"physical_gpu_independently_qualified\":false,\"cre_live_isolation_qualified\":false,\"guest_gpu_isa_executed\":false,\"result\":[",device_type(props.deviceType),props.vendorID,props.deviceID,count,mismatches);
    for(uint32_t i=0;i<count;i++)fprintf(receipt,"%s%u",i?",":"",out[i]);
    fprintf(receipt,"]}\n");fclose(receipt);
    vkUnmapMemory(device,buffers[2].memory);
    printf("VULKAN_DEVICE_TYPE=%s COUNT=%u MISMATCHES=%u\n",device_type(props.deviceType),count,mismatches);
    free(input);free(spirv);
    vkDestroyFence(device,fence,NULL);vkDestroyCommandPool(device,cmd_pool,NULL);vkDestroyDescriptorPool(device,pool,NULL);
    vkDestroyPipeline(device,pipe,NULL);vkDestroyShaderModule(device,module,NULL);vkDestroyPipelineLayout(device,layout,NULL);vkDestroyDescriptorSetLayout(device,dsl,NULL);
    for(int i=0;i<3;i++){vkDestroyBuffer(device,buffers[i].buffer,NULL);vkFreeMemory(device,buffers[i].memory,NULL);}
    vkDestroyDevice(device,NULL);vkDestroyInstance(instance,NULL);
    return mismatches?1:0;
}