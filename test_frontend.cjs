// Exercise page logic with a small DOM fixture; no browser or live data is used.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const html = fs.readFileSync('index.html', 'utf8')
  .replaceAll('__DEVHUB_BASE_PATH__', '')
  .replaceAll('__DEVHUB_BASE_PATH_JSON__', JSON.stringify(''));
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
new vm.Script(script);

function element() {
  return {
    value: '', textContent: '', innerHTML: '', style: {}, dataset: {}, children: [], isConnected: true,
    offsetWidth: 200, offsetHeight: 80,
    classList: {
      values: new Set(),
      toggle(key, on) { if (on) this.values.add(key); else this.values.delete(key); },
      add(key) { this.values.add(key); }, remove(key) { this.values.delete(key); },
    },
    focus() {}, addEventListener() {}, setAttribute(key, value) { this[key] = value; },
    removeAttribute(key) { delete this[key]; },
    closest() { return null; }, matches() { return false; }, remove() {}, insertAdjacentElement() {},
    append() {}, replaceChildren() {},
    querySelector() { return this.button || (this.button = element()); },
    querySelectorAll() { return []; },
    getBoundingClientRect() { return {left: 10, bottom: 50}; },
  };
}
const ids = new Map();
const get = id => { if (!ids.has(id)) ids.set(id, element()); return ids.get(id); };
const navs = ['overview', 'projects', 'tasks', 'updates', 'users', 'project-management','notifications','todos','weekly-management'].map(view => Object.assign(element(), {dataset: {view}}));
const restricted = [navs[4], get('newTask'), get('newProject'), get('newManagedProject'),get('newWeekly')];
const right = element();
const documentHandlers=new Map();
const context = vm.createContext({
  console, Intl, Date, String, Number, Object,
  MutationObserver: class { observe() {} disconnect() {} },
  requestAnimationFrame(cb) { cb(); return 1; },
  FormData: class { constructor(target) { this.data = target.data || {}; } get(key) { return this.data[key] ?? null; } getAll(key) { return this.data[key] || []; } },
  setTimeout() {return 1;}, clearTimeout() {}, setInterval(){return 1;}, clearInterval(){}, localStorage:{data:new Map(),getItem(key){return this.data.get(key)||null},setItem(key,value){this.data.set(key,String(value))}}, sessionStorage:{data:new Map(),get length(){return this.data.size},key(i){return Array.from(this.data.keys())[i]??null},getItem(key){return this.data.get(key)||null},setItem(key,value){this.data.set(key,String(value))},removeItem(key){this.data.delete(key)}}, location: {hash: ''},
  window: {innerWidth: 1000, innerHeight: 700, addEventListener() {}},
  document: {
    body:element(),
    createElement: () => element(),
    getElementById: get,
    querySelectorAll: selector => selector === '[data-view]' ? navs : selector === '.adminOnly' ? restricted : [],
    querySelector: selector => selector==='.rightcol'?right:null, addEventListener(name,handler){if(!documentHandlers.has(name))documentHandlers.set(name,[]);documentHandlers.get(name).push(handler)},
  },
  fetch: async () => ({ok: true, json: async () => ({user: null})}),
});
vm.runInContext(script, context);
get('filter').value = '全部';
vm.runInContext(`
  state.user={id:1,name:'管理员',role:'admin'};
  state.users=[state.user,{id:2,name:'张三',username:'zhangsan',role:'dev'},{id:3,name:'李四',username:'lisi',role:'product'}];
  state.projects=[{id:1,name:'项目甲',description:''},{id:2,name:'项目乙',description:''}];
  state.modules=[{id:11,project_id:1,name:'甲模块',description:''},{id:12,project_id:1,name:'甲第二模块',description:''},{id:22,project_id:2,name:'乙模块',description:''}];
  state.tasks=[
    {id:1,title:'用户中心',project_id:1,module_id:11,description:'',status:'进行中',start_date:'2026-10-01',end_date:'2026-11-01',progress:50,progress_updated_at:'2026-10-26T10:00:00',progress_note:'<script>长说明</script>',assignees:[{id:2,name:'张三',role:'开发人'}],updates:[{id:1,name:'张三',percent:50,note:'已完成登录',update_date:'2026-10-26',created_at:'2026-10-26T10:00:00'}]},
    {id:2,title:'需求梳理',project_id:2,description:'',status:'待开始',start_date:'2026-10-01',end_date:'2026-11-01',progress:0,assignees:[{id:3,name:'李四',role:'验收人'}],updates:[]}
  ];render();
`, context);
assert.equal(get('pageTitle').textContent, '项目总览');
assert(get('tasks').innerHTML.includes('2026-10-26 10:00:00'));
assert(get('tasks').innerHTML.includes('&lt;script&gt;长说明&lt;/script&gt;'));
assert(!get('tasks').innerHTML.includes('<script>长说明'));
assert(get('tasks').innerHTML.includes('class="taskname task-text-preview"'));
assert(get('tasks').innerHTML.includes('data-note="用户中心"'));
assert(html.includes('.task-text-preview{display:block;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'));
const taskPreview=element();taskPreview.dataset.note='完整的任务说明'.repeat(40);
for(const handler of documentHandlers.get('mouseover')||[])handler({target:{closest(selector){return selector.includes('.task-text-preview')?taskPreview:null}}});
assert.equal(get('noteTooltip').textContent,taskPreview.dataset.note);
assert(!get('noteTooltip').classList.values.has('hide'));
vm.runInContext('hideNote()',context);
for(const [field,value,valid] of [['title','中文Ab09-_',true],['title','〇㐀繁體',true],['title','a'.repeat(50),true],['title','a'.repeat(51),false],['title','有 空格',false],['title','a\n',false],['title','a😀',false],['title','名称.1',false],['description','中文AB09-_.,@*+#&，。、\\/[]【】',true],['description','说'.repeat(500),true],['description','说'.repeat(501),false],['description','',true],['description','有 空格',false],['description','换\n行',false],['description','括号()',false],['description','冒号：',false],['description','等号=',false]]){
  context.testField=field;context.testValue=value;
  assert.equal(vm.runInContext('taskFieldWarning(testField,testValue)',context)==='',valid,field+': '+value.slice(0,30));
}
context.location.hash = '#project-management';
vm.runInContext('render()', context);
assert.equal(get('pageTitle').textContent, '项目管理');
assert(!get('projectManagementPanel').classList.values.has('hide'));
assert(get('taskLayout').classList.values.has('hide'));
assert(get('managedProjects').innerHTML.includes('manageModules(1)'));
assert(get('managedProjects').innerHTML.includes('deleteProject(1)'));
get('projectSearch').value = '项目甲';
vm.runInContext('renderProjectManagement()', context);
assert(!get('managedProjects').innerHTML.includes('项目乙'));
get('projectSearch').value = '';
vm.runInContext('deleteProject(1)', context);
assert.equal(get('modalTitle').textContent, '删除项目');
assert(get('modalbody').innerHTML.includes('1 项任务'));
assert(get('modalbody').innerHTML.includes('2 个模块'));
vm.runInContext('manageModules(1)', context);
assert(get('modalbody').innerHTML.includes('甲第二模块'));
assert(!get('modalbody').innerHTML.includes('乙模块'));
vm.runInContext('editModule(1,11)', context);
assert.equal(get('modalTitle').textContent, '编辑模块');
vm.runInContext('deleteModule(11)', context);
assert(get('modalbody').innerHTML.includes('任务会保留'));
context.location.hash = '#projects';
vm.runInContext('render()', context);
assert(!get('projectsPanel').classList.values.has('hide'));
assert(get('projectCards').innerHTML.includes('用户中心'));
assert(get('projectCards').innerHTML.includes('50%'));
vm.runInContext('viewProject(2)', context);
assert.equal(context.location.hash, 'tasks');
assert(get('tasks').innerHTML.includes('需求梳理'));
assert(!get('tasks').innerHTML.includes('用户中心'));
context.location.hash = '#users';
vm.runInContext('render()', context);
assert(!get('usersPanel').classList.values.has('hide'));
assert(get('usersTable').innerHTML.includes('zhangsan'));
get('userRoleFilter').value = 'product';
vm.runInContext('renderUsers()', context);
assert(get('usersTable').innerHTML.includes('lisi'));
assert(!get('usersTable').innerHTML.includes('zhangsan'));
vm.runInContext('editUser(2)', context);
assert.equal(get('modalTitle').textContent, '编辑账号');
assert(get('modalbody').innerHTML.includes('value="product"'));
vm.runInContext('deleteTask(1)', context);
assert.equal(get('modalTitle').textContent, '删除任务');
assert(get('modalbody').innerHTML.includes('用户中心'));
vm.runInContext('editTask(1)', context);
assert(vm.runInContext("$('taskForm').onsubmit===saveTask", context));
assert(get('modalbody').innerHTML.includes('name="project_id"'));
assert(get('modalbody').innerHTML.includes('name="module_id"'));
assert(get('modalbody').innerHTML.includes('甲模块'));
assert(!get('modalbody').innerHTML.includes('乙模块'));
vm.runInContext('taskProjectChanged(2)', context);
assert(get('taskModuleSelect').innerHTML.includes('乙模块'));
assert(!get('taskModuleSelect').innerHTML.includes('甲模块'));
assert(get('modalbody').innerHTML.includes('李四')); // All account roles can participate.
assert(get('modalbody').innerHTML.includes('name="developers"'));
assert(get('modalbody').innerHTML.includes('name="reviewers"'));
assert(!get('modalbody').innerHTML.includes('name="role_'));
vm.runInContext('openModal("新建任务",taskFields())', context);
assert(get('modalbody').innerHTML.includes('name="title" required maxlength="50"'));
assert(get('modalbody').innerHTML.includes('name="description" rows="3" maxlength="500"'));
assert(get('modalbody').innerHTML.includes('class="task-field-help"'));
assert(get('modalbody').innerHTML.includes('aria-label="任务名称填写规则"'));
assert(get('modalbody').innerHTML.includes('aria-label="任务说明填写规则"'));
assert(!get('modalbody').innerHTML.includes('class="task-field-hint"'));
assert(!get('modalbody').innerHTML.includes('id="taskTitleHelp"'));
assert(get('modalbody').innerHTML.includes('请选择项目'));
assert(!get('modalbody').innerHTML.includes('未分配模块'));
assert(get('modalbody').innerHTML.includes('id="taskModuleSelect" name="module_id" required'));
assert(!get('modalbody').innerHTML.includes('value="1" selected'));
assert(!get('modalbody').innerHTML.includes('value="2" selected'));
vm.runInContext("state.projects.push({id:3,name:'默认项目',description:''});openModal('新建任务',taskFields())",context);
assert(!get('modalbody').innerHTML.includes('默认项目'));
vm.runInContext("state.tasks[0].assignees.push({id:2,name:'张三',role:'验收人'});editTask(1)",context);
assert(get('modalbody').innerHTML.includes('name="developers" value="2" checked'));
assert(get('modalbody').innerHTML.includes('name="reviewers" value="2" checked'));
const tooltipTarget = element();
tooltipTarget.dataset.note = '全文 <b>不会被当作HTML</b>';
context.noteTarget = tooltipTarget;
vm.runInContext('showNote(noteTarget)', context);
assert.equal(get('noteTooltip').textContent, tooltipTarget.dataset.note);
assert(!get('noteTooltip').classList.values.has('hide'));
vm.runInContext('hideNote()', context);
assert(get('noteTooltip').classList.values.has('hide'));
vm.runInContext("state.user={id:2,name:'张三',role:'dev'};render()", context);
assert(get('usersPanel').classList.values.has('hide'));
assert.equal(get('pageTitle').textContent, '项目总览');
assert.equal(get('usersTable').innerHTML, '');
assert(restricted.every(item => item.classList.values.has('hide')));
assert(!get('tasks').innerHTML.includes('deleteTask('));
context.location.hash = '#project-management';
vm.runInContext('render()', context);
assert(!get('projectManagementPanel').classList.values.has('hide'));
assert(!get('managedProjects').innerHTML.includes('deleteProject('));
assert.equal(get('pageTitle').textContent, '项目管理');
context.location.hash = '#updates';
vm.runInContext('render()', context);
assert(!get('records').innerHTML.includes('已完成登录')); // Project 2 is currently active from viewProject(2).
vm.runInContext("setGlobalProject('',true)", context);
assert(get('records').innerHTML.includes('已完成登录'));
get('recordSearch').value = '不存在';
vm.runInContext('renderRecords()', context);
assert.equal(get('recordCount').textContent, '0 条');
context.location.hash='#notifications';
vm.runInContext(`state.user={id:2,name:'张三',role:'dev'};state.notifications=[{id:77,title:'本轮汇报',scope_name:'项目甲',starts_at:Math.floor(Date.now()/1000)-60,due_at:Math.floor(Date.now()/1000)+3600,status:'汇报中',note:'说明阻塞',read_at:null,pending_count:1,submitted_count:0,required_count:1,overdue_count:0,items:[{task_id:1,task_title:'用户中心',progress:50,submitted_at:null}]}];state.tasks[0].report_reminders=[{request_id:77,title:'本轮汇报',published_at:Math.floor(Date.now()/1000)-60,starts_at:0,due_at:Math.floor(Date.now()/1000)+3600,pending_names:['张三'],overdue:false,maintenance_stale:true}];`,context);
get('projectFilter').value='';get('moduleFilter').value='';get('filter').value='全部';
vm.runInContext('render()',context);
assert.equal(get('pageTitle').textContent,'通知中心');
assert(!get('notificationsPanel').classList.values.has('hide'));
assert.equal(get('unreadBadge').textContent,1);
assert(get('notificationCards').innerHTML.includes('beginReport(77,1)'));
assert(get('tasks').innerHTML.includes('needs-report'));
assert(get('tasks').innerHTML.includes('维护时间为空或早于通知发布'));
vm.runInContext('updateTask(1,77)',context);
assert.equal(get('modalTitle').textContent,'提交进度汇报');
assert(get('modalbody').innerHTML.includes('本轮汇报'));
assert(get('modalbody').innerHTML.includes('name="up_note" rows="3" maxlength="200"'));
get('filter').value='待汇报';vm.runInContext('render()',context);
assert.equal(get('taskCount').textContent,'1 项');
vm.runInContext("state.user={id:1,name:'管理员',role:'admin'};publishReport(1)",context);
assert(get('modalbody').innerHTML.includes('name="starts_at"'));
assert(get('modalbody').innerHTML.includes('name="due_at"'));
assert(get('modalbody').innerHTML.includes('value="1" selected'));
assert(html.includes('class="devhub-wordmark"'));
assert(!html.includes('class="login-wordmark">LOGIN'));
assert(html.includes('href="favicon.ico?v=3"'));
vm.runInContext("$('sidebarToggle').onclick()",context);
assert(context.document.body.classList.values.has('sidebar-collapsed'));
assert.equal(context.localStorage.getItem('development-management.sidebarCollapsed'),'1');
assert.equal(get('sidebarToggle')['aria-expanded'],'false');
vm.runInContext("$('sidebarToggle').onclick()",context);
assert(!context.document.body.classList.values.has('sidebar-collapsed'));
assert(!html.includes('<div class="eyebrow">研发管理</div>'));
assert(!html.includes('<div class="navlabel">工作空间</div>'));
vm.runInContext(`state.todos=[{key:'weekly:1:2',kind:'weekly',title:'研发周报',user_id:2,user_name:'张三',request_id:1,due_at:Math.floor(Date.now()/1000)+3600,done:false,overdue:false,status:'待处理'},{key:'report:1:1:2',kind:'progress_report',title:'进度汇报',user_id:2,user_name:'张三',task_id:1,request_id:77,due_at:Math.floor(Date.now()/1000)-100,done:false,overdue:true,status:'已逾期'},{key:'task:1:2',kind:'dev_task',title:'用户中心',user_id:2,user_name:'张三',task_id:1,due_at:Math.floor(Date.now()/1000)+3600,done:true,overdue:false,status:'已完成'}];state.weekly_requests=[{id:1,title:'研发周报',week_start:'2026-10-19',week_end:'2026-10-25',due_at:Math.floor(Date.now()/1000)+3600,submitted_count:0,required_count:3,pending_count:3,overdue_count:0}];render()`,context);
context.location.hash='#todos';vm.runInContext('render()',context);
assert.equal(get('pageTitle').textContent,'我的代办');
assert(!get('todoRows').innerHTML.includes('周报任务'));
assert.equal(get('todoBadge').textContent,0);
get('todoUser').value='all';vm.runInContext('renderTodos()',context);
assert(get('todoRows').innerHTML.includes('周报任务'));
assert(get('todoRows').innerHTML.includes('进度汇报'));
assert(!get('todoRows').innerHTML.includes('openTodoTask(1)')); // Completed excluded by default.
get('todoType').value='weekly';vm.runInContext('renderTodos()',context);
assert(get('todoRows').innerHTML.includes('研发周报'));
assert(!get('todoRows').innerHTML.includes('进度汇报'));
context.location.hash='#weekly-management';vm.runInContext('render()',context);
assert(!get('weeklyManagementPanel').classList.values.has('hide'));
assert(get('weeklyRows').innerHTML.includes('查看填写情况'));
vm.runInContext('createWeekly()',context);
assert(get('modalbody').innerHTML.includes('name="week_start"'));
assert(get('modalbody').innerHTML.includes('name="due_at"'));
vm.runInContext("state.user={id:2,name:'张三',role:'dev'};render()",context);
assert(!get('weeklyManagementPanel').classList.values.has('hide'));
get('projectFilter').value='';get('moduleFilter').value='';get('filter').value='全部';get('search').value='';
vm.runInContext("state.task_scope=null;state.user={id:2,name:'张三',role:'dev'};render()",context);
assert(get('myTaskScope').classList.values.has('selected'));
assert(!get('tasks').innerHTML.includes('需求梳理'));
vm.runInContext("state.task_scope='all';render()",context);
assert(get('allTaskScope').classList.values.has('selected'));
assert(get('tasks').innerHTML.includes('需求梳理'));
assert(!get('tasks').innerHTML.includes('updateTask(2)'));
assert(get('tasks').innerHTML.includes('仅查看'));
assert(html.includes('aria-label="任务查看范围"'));
assert(html.includes('id="sidebarBackdrop"'));
assert(html.includes('grid-template-columns:76px minmax(0,1fr)'));
assert(html.includes('max-height:calc(100dvh - 24px)'));
context.location.hash='#weekly-detail/9';
vm.runInContext(`state.user={id:1,name:'管理员',role:'admin'};state.weekly_detail_request_key='#weekly-detail/9';state.weekly_detail={id:9,title:'周报详情测试',week_start:'2026-10-19',week_end:'2026-10-25',due_at:Math.floor(Date.now()/1000)+3600,entries:[{user_id:2,name:'张三',username:'zhangsan',submitted_at:Math.floor(Date.now()/1000),updated_at:Math.floor(Date.now()/1000),content:'工作总结'.repeat(40)+'<script>文本</script>'},{user_id:3,name:'李四',username:'lisi',submitted_at:null,updated_at:null,content:''}]};render()`,context);
assert.equal(get('pageTitle').textContent,'周报详情');
assert(!get('weeklyDetailPanel').classList.values.has('hide'));
assert(get('weeklyDetailRows').innerHTML.includes('weekly-preview'));
assert(get('weeklyDetailRows').innerHTML.includes('showNote(this)'));
assert(get('weeklyDetailRows').innerHTML.includes('&lt;script&gt;文本&lt;/script&gt;'));
assert(get('weeklyDetailRows').innerHTML.includes('张三'));
assert(get('weeklyDetailRows').innerHTML.includes('李四'));
get('weeklyDetailStatus').value='pending';vm.runInContext('renderWeeklyDetail()',context);
assert(!get('weeklyDetailRows').innerHTML.includes('张三'));
assert(get('weeklyDetailRows').innerHTML.includes('李四'));
vm.runInContext("state.user={id:2,name:'张三',role:'dev'};render()",context);
assert(!get('weeklyDetailPanel').classList.values.has('hide'));
assert(get('weeklyDetailRows').innerHTML.includes('李四'));
assert.equal(vm.runInContext("passwordWarning('ValidPass123!')",context),'');
assert(vm.runInContext("passwordWarning('lower12345')",context));
assert(vm.runInContext("passwordWarning('Valid Pass123!')",context));
vm.runInContext('changeOwnPassword()',context);
assert.equal(get('modalTitle').textContent,'修改密码');
assert(get('modalbody').innerHTML.includes('name="current_password"'));
assert(get('modalbody').innerHTML.includes('name="confirm_password"'));
assert(html.includes('class="task-total" id="taskCount"'));
assert(!html.includes('<span class="paneltitle">研发任务</span>'));
assert(html.includes('class="member-trigger"'));
assert(html.includes('class="member-search"'));
assert(!html.includes('class="devhub-dot"'));
const summary=element(),memberCount=element(),emptyMatch=element(),popup=element(),memberSearch=element();
const choices=[{dataset:{memberName:'张三'},hidden:false},{dataset:{memberName:'李四'},hidden:false}];
let memberChecked=[{dataset:{userName:'张三'}},{dataset:{userName:'李四'}}];
const memberRoot={dataset:{memberLabel:'开发人'},querySelector(selector){return {'.member-summary':summary,'.member-selected-count':memberCount,'.member-empty':emptyMatch,'.member-popup':popup,'.member-search':memberSearch,'.member-trigger':{getBoundingClientRect(){return {left:20,top:520,bottom:560,width:240}}}}[selector]},querySelectorAll(selector){return selector==='input[type="checkbox"]:checked'?memberChecked:choices}};
context.memberInput={closest(){return memberRoot}};
vm.runInContext('updateMemberSummary(memberInput)',context);
assert.equal(summary.textContent,'张三、李四');assert.equal(memberCount.textContent,'2 人');
memberChecked=[];vm.runInContext('updateMemberSummary(memberInput)',context);assert.equal(summary.textContent,'请选择开发人');
memberSearch.closest=()=>memberRoot;memberSearch.value='李';context.memberSearch=memberSearch;
vm.runInContext('filterMemberOptions(memberSearch)',context);assert(choices[0].hidden);assert(!choices[1].hidden);
context.memberRoot=memberRoot;vm.runInContext('positionMemberDropdown(memberRoot)',context);assert(parseFloat(popup.style.top)>=0);
vm.runInContext('openModal("关闭行为测试",taskFields())',context);
for(const handler of documentHandlers.get('pointerdown')||[])handler({target:{closest(){return null}}});
assert.equal(get('modal').style.display,'grid');
for(const handler of documentHandlers.get('keydown')||[])handler({key:'Escape'});
assert.equal(get('modal').style.display,'grid');
assert.equal(get('modal').onclick,undefined);
vm.runInContext("$('close').onclick()",context);assert.equal(get('modal').style.display,'none');
assert(!html.includes('id="cancel"'));
vm.runInContext(`state.user={id:1,name:'管理员',role:'admin'};state.bug_projects=[{id:1,name:'项目甲'}];state.bug_modules=[{id:11,project_id:1,name:'账号模块'}];state.bug_users=[{id:2,name:'张三',role:'dev'},{id:5,name:'测试人员',role:'test'},{id:6,name:'需求人员',role:'product'}];state.bugs=[{id:3,project_id:1,module_id:11,title:'登录异常',description:'复现步骤',severity:'严重',status:'待处理',resolution:'',due_date:null,created_by:1,created_at:'2026-10-26T00:00:00',updated_at:'2026-10-26T00:00:00',assignees:[{id:2,name:'张三',role:'研发人员',assignment_role:'developer'},{id:5,name:'测试人员',role:'测试人员',assignment_role:'tester'}],can_edit:true,can_process:true,can_develop:true,can_close:true,can_delete:true}];`,context);
context.location.hash='#bugs';vm.runInContext('render()',context);
assert.equal(get('pageTitle').textContent,'缺陷管理');
assert(!get('bugsPanel').classList.values.has('hide'));
assert(get('bugRows').innerHTML.includes('登录异常'));
assert(get('bugRows').innerHTML.includes('deleteBug(3)'));
vm.runInContext('openBugForm(state.bugs[0])',context);
assert(get('modalbody').innerHTML.includes('name="developers"'));
assert(!get('modalbody').innerHTML.includes('name="testers"'));
assert(get('modalbody').innerHTML.includes('研发人员'));
assert(!get('modalbody').innerHTML.includes('需求人员'));
vm.runInContext("state.user={id:2,name:'张三',role:'dev'};state.bugs[0].can_edit=false;state.bugs[0].can_close=false;state.bugs[0].can_delete=false;openBugForm(state.bugs[0])",context);
assert(!get('modalbody').innerHTML.includes('name="title"'));
assert(get('modalbody').innerHTML.includes('待验证'));
assert(!get('modalbody').innerHTML.includes('已关闭'));
vm.runInContext("state.user={id:1,name:'管理员',role:'admin'};state.availability_key='fixture';state.availability={start:'2030-03-15',end:'2030-03-16',total_count:3,idle_count:1,busy_count:2,developers:[{id:4,name:'王五',username:'wangwu',task_count:0,bug_count:0,unplanned_bug_count:0,idle:true,tasks:[],bugs:[]}]}",context);
context.location.hash='#availability';vm.runInContext('render()',context);
assert.equal(get('pageTitle').textContent,'人员排期');
assert(get('availabilityRows').innerHTML.includes('王五'));
assert(get('availabilityRows').innerHTML.includes('无工作任务'));
vm.runInContext("state.user={id:2,name:'张三',role:'dev'};render()",context);
assert(!get('availabilityPanel').classList.values.has('hide'));
assert(get('availabilityRows').innerHTML.includes('王五'));
assert.notEqual(vm.runInContext('state.availability',context),null);
assert(html.indexOf('href="#todos"')<html.indexOf('href="#overview"'));
assert(html.includes('class="nav-text">我的代办'));
assert(html.includes('font:16px'));
vm.runInContext(`state.user={id:1,name:'管理员',role:'admin'};state.weekly_requests=[{id:71,title:'全部已填写',week_start:'2026-10-19',week_end:'2026-10-25',due_at:1,required_count:3,submitted_count:3,pending_count:0,overdue_count:0},{id:72,title:'仍有人员未填',week_start:'2026-10-26',week_end:'2026-11-01',due_at:1,required_count:3,submitted_count:2,pending_count:1,overdue_count:1},{id:73,title:'第二个完成周报',week_start:'2026-11-02',week_end:'2026-11-08',due_at:1,required_count:2,submitted_count:2,pending_count:0,overdue_count:0}];renderWeeklyAndTodos()`,context);
assert(get('weeklyRows').innerHTML.includes('所有人填写完成后可导出'));
assert(get('exportWeekly').disabled);
vm.runInContext('selectWeekly(72,true);selectWeekly(71,true)',context);
assert.equal(vm.runInContext('weeklySelection.size',context),1);
assert(get('selectAllWeekly').indeterminate);
assert(!get('exportWeekly').disabled);
vm.runInContext('selectAllWeekly(true)',context);
assert.equal(vm.runInContext('weeklySelection.size',context),2);
assert(get('selectAllWeekly').checked);
vm.runInContext('state.weekly_requests[0].pending_count=1;renderWeeklyAndTodos()',context);
assert.equal(vm.runInContext('weeklySelection.size',context),1);
assert(!vm.runInContext('weeklySelection.has(71)',context));
vm.runInContext('selectAllWeekly(false)',context);
assert(get('exportWeekly').disabled);
assert(html.includes('<title>DevHub</title>'));
assert(html.includes('<span class="sidebar-name">DevHub</span>'));
assert(html.includes('name="content" rows="12"'));
assert(!html.includes('name="next_plan"'));
assert(!html.includes('name="issues"'));
assert(html.includes('<svg class="login-art"'));
vm.runInContext("saveAuth({token:'test-token',expires_at:Math.floor(Date.now()/1000)+60});showSessionExpired()",context);
assert.equal(get('sessionExpired').style.display,'grid');
assert.equal(vm.runInContext('authToken',context),'');
assert.notEqual(get('app').style.display,'none'); // Navigation waits for acknowledgement.
vm.runInContext("$('confirmRelogin').onclick()",context);
assert.equal(get('sessionExpired').style.display,'none');
assert.equal(get('app').style.display,'none');
assert.equal(get('login').style.display,'grid');
assert.equal(context.location.hash,'login');
console.log('PASS: dropdown multiselect/search, X-only modal dismissal, weekly detail routing/filter/preview, password form/policy, task scopes/read-only actions, mobile layout and branding.');

// Binary downloads retain Bearer authentication and display expiry/failure prompts.
(async()=>{
  await new Promise(resolve=>setImmediate(resolve));
  vm.runInContext("state.user={id:1,name:'管理员',role:'admin'};state.weekly_requests=[{id:71,required_count:3,submitted_count:3,pending_count:0}];selectWeekly(71,true);authToken='export-token'",context);
  let downloaded=false,clicked=false,request;
  context.URL={createObjectURL(blob){assert.equal(blob,'xlsx-blob');return 'blob:weekly'},revokeObjectURL(){}};
  context.document.createElement=()=>({click(){clicked=true},remove(){}});
  context.document.body.appendChild=()=>{downloaded=true};
  context.fetch=async(url,options)=>{request={url,options};return {ok:true,blob:async()=>'xlsx-blob'}};
  await vm.runInContext('exportWeekly()',context);
  assert.equal(request.url,'/api/weekly-requests/export');
  assert.equal(request.options.headers.Authorization,'Bearer export-token');
  assert.deepEqual(JSON.parse(request.options.body),{request_ids:[71]});
  assert(downloaded&&clicked);
  context.fetch=async()=>({ok:false,status:400,json:async()=>({error:'尚未全部填写完成'})});
  await vm.runInContext('exportWeekly()',context);
  assert.equal(get('toast').textContent,'尚未全部填写完成');
  context.fetch=async()=>({ok:false,status:401,json:async()=>({error:'请先登录'})});
  await vm.runInContext('exportWeekly()',context);
  assert.equal(get('sessionExpired').style.display,'grid');
  assert.equal(vm.runInContext('weeklyExporting',context),false);
  console.log('PASS: completed-weekly selection, multi-export, selection pruning, authenticated XLSX download, failure/expiry prompts.');
  vm.runInContext("expiredPrompt=false;saveAuth({token:'initial-token',expires_at:Math.floor(Date.now()/1000)+60});showRequiredPasswordChange({id:1,username:'root_dev',name:'初始管理员',role:'admin',must_change_password:true})",context);
  assert.equal(get('app').style.display,'none');
  assert.equal(get('login').style.display,'none');
  assert.equal(get('modal').style.display,'grid');
  assert.equal(get('modalTitle').textContent,'首次登录 · 修改密码');
  assert(get('modalbody').innerHTML.includes('完成后才能使用系统'));
  vm.runInContext('render()',context);
  assert.equal(get('app').style.display,'none');
  vm.runInContext("$('close').onclick()",context);
  assert.equal(get('login').style.display,'grid');
  assert.equal(vm.runInContext('authToken',context),'');
  context.fetch=async()=>({ok:true,json:async()=>({user:{id:1,username:'root_dev',name:'初始管理员',role:'admin',must_change_password:1}})});
  await vm.runInContext("saveAuth({token:'refreshed-token',expires_at:Math.floor(Date.now()/1000)+60});boot()",context);
  assert.equal(get('modalTitle').textContent,'首次登录 · 修改密码');
  assert.equal(get('app').style.display,'none');
  context.fetch=async()=>({ok:false,status:403,json:async()=>({code:'PASSWORD_CHANGE_REQUIRED',error:'首次登录必须先修改密码',user:{id:1,username:'root_dev',role:'admin',must_change_password:true}})});
  await assert.rejects(vm.runInContext("api('/data')",context),/首次登录必须先修改密码/);
  context.window.DevHubCrypto={encrypt:async body=>body};
  context.fetch=async()=>({ok:true,json:async()=>({ok:true,reauthenticate:true})});
  const passwordForm=element();passwordForm.data={current_password:'root_dev',new_password:'NewSecret123!',confirm_password:'NewSecret123!'};
  context.passwordEvent={preventDefault(){},target:passwordForm};
  await vm.runInContext("$('taskForm').onsubmit(passwordEvent)",context);
  assert.equal(vm.runInContext('state.user.must_change_password',context),false);
  assert.equal(get('modal').style.display,'none');
  assert.equal(get('sessionExpiredTitle').textContent,'密码已修改');
  assert.equal(vm.runInContext('authToken',context),'');
  console.log('PASS: mandatory initial password change, refresh persistence, API enforcement prompt, close-to-login and reauthentication.');
  vm.runInContext("state.user={id:1,name:'管理员',role:'dev',roles:['admin','dev']};state.users=[state.user,{id:2,name:'多角色人员',username:'hybrid',role:'project_manager',roles:['project_manager','dev_manager','dev','test']}];expiredPrompt=false;renderUsers();editUser(2)",context);
  assert(get('modalbody').innerHTML.includes('角色（可多选）'));
  assert.equal((get('modalbody').innerHTML.match(/name="account_roles"/g)||[]).length,6);
  assert(get('modalbody').innerHTML.includes('value="project_manager" checked'));
  assert(get('modalbody').innerHTML.includes('value="dev_manager" checked'));
  assert(get('modalbody').innerHTML.includes('value="dev" checked'));
  assert(get('modalbody').innerHTML.includes('value="test" checked'));
  get('userRoleFilter').value='test';vm.runInContext('renderUsers()',context);
  assert(get('usersTable').innerHTML.includes('多角色人员'));
  const accountForm=element();accountForm.data={name:'多角色人员',username:'hybrid',account_roles:['project_manager','dev_manager','dev','test'],password:''};
  context.accountEvent={preventDefault(){},target:accountForm};
  const originalLoad=vm.runInContext('load',context);vm.runInContext('load=async()=>{}',context);
  let savedAccount;
  context.fetch=async(url,options)=>{savedAccount=JSON.parse(options.body);return {ok:true,json:async()=>({ok:true})}};
  await vm.runInContext("$('taskForm').onsubmit(accountEvent)",context);
  assert.deepEqual(savedAccount.roles,['project_manager','dev_manager','dev','test']);
  vm.runInContext('editUser(2)',context);accountForm.data.account_roles=[];savedAccount=null;
  await vm.runInContext("$('taskForm').onsubmit(accountEvent)",context);
  assert.equal(savedAccount,null);assert.equal(get('accountError').textContent,'请至少选择一个角色');
  vm.runInContext("state.user={id:2,name:'项目经理',role:'project_manager',roles:['project_manager','dev_manager']};render()",context);
  assert(restricted.every(e=>e.classList.values.has('hide')));
  context.originalLoad=originalLoad;vm.runInContext('load=originalLoad',context);
  console.log('PASS: six account roles, multiple selections, role filtering/saving, empty selection rejection and ordinary manager permissions.');
  for(const role of ['project_manager','dev_manager','dev','product','test']){
    context.testRole=role;
    vm.runInContext("state.user={id:2,name:'成员',role:testRole,roles:[testRole]};render()",context);
    assert.equal(vm.runInContext('menuViews().length',context),10);
    assert(!vm.runInContext("canView('users')",context));
    for(const view of ['project-management','weekly-management','availability']){
      context.location.hash='#'+view;vm.runInContext('render()',context);
      assert.equal(get('pageTitle').textContent,{'project-management':'项目管理','weekly-management':'周报管理',availability:'人员排期'}[view]);
    }
    assert(!get('weeklyRows').innerHTML.includes('data-weekly-select'));
    assert(!get('managedProjects').innerHTML.includes('deleteProject('));
  }
  context.fetch=async()=>({ok:true,json:async()=>({ok:true})});
  context.location.hash='#tasks';
  vm.runInContext("state.user={id:2,name:'成员',role:'dev'};state.tasks=[{id:101,title:'任务',progress:50,start_date:today,end_date:today,assignees:[{id:2,role:'开发人'}]}];state.notifications=[];updateTask(101);load=async()=>{}",context);
  assert(get('modalbody').innerHTML.includes('onclick="markProgressComplete()">已完成</button>'));
  assert(get('modalbody').innerHTML.includes('type="button" class="ghost"'));
  let progressRequest=null;
  context.fetch=async(url,options)=>{progressRequest={url,body:JSON.parse(options.body)};return {ok:true,json:async()=>({ok:true})}};
  vm.runInContext('markProgressComplete()',context);
  assert.equal(get('progressPercent').value,'100');assert.equal(progressRequest,null);
  assert.equal(get('modal').style.display,'grid');
  const progressForm=element();progressForm.data={up_percent:get('progressPercent').value,up_date:'2026-10-26',up_note:'已完成'};
  context.progressEvent={preventDefault(){},target:progressForm};
  await vm.runInContext("$('taskForm').onsubmit(progressEvent)",context);
  assert.equal(progressRequest.url,'/api/tasks/101/updates');assert.equal(progressRequest.body.percent,100);
  assert.equal(get('modal').style.display,'none');
  console.log('PASS: ten shared menus for every nonadmin role, admin-only actions and 100% completion shortcut with explicit submission.');

  // Wave 2 UX: password visibility toggle, draft restore/clear, sliding refresh, lightweight polling, '/' shortcut
  get('password').type='password';
  const pwBtn=Object.assign(element(),{dataset:{pwTarget:'password'}});
  context.pwBtn=pwBtn;
  vm.runInContext('togglePasswordVisibility(pwBtn)',context);
  assert.equal(get('password').type,'text');
  assert.equal(pwBtn.textContent,'隐藏');
  assert.equal(pwBtn['aria-pressed'],'true');
  vm.runInContext('togglePasswordVisibility(pwBtn)',context);
  assert.equal(get('password').type,'password');
  assert.equal(pwBtn.textContent,'显示');
  assert.equal(pwBtn['aria-pressed'],'false');

  // Draft auto-save restore in weekly report and clearAllDrafts on logout/showLogin
  vm.runInContext("state.user={id:2,name:'张三',role:'dev'};state.weekly_notifications=[{id:88,title:'第10周周报',due_at:Math.floor(Date.now()/1000)+3600,content:''}];saveDraft('weekly.88','未提交的周报草稿');",context);
  context.fetch=async()=>({ok:true,json:async()=>({ok:true})});
  vm.runInContext('load=async()=>{}',context);
  await vm.runInContext('fillWeekly(88)',context);
  assert(get('modalbody').innerHTML.includes('未提交的周报草稿'));
  assert(get('modalbody').innerHTML.includes('已恢复上次未提交草稿'));
  context.document.createElement = () => element();
  vm.runInContext("saveDraft('bug.new', JSON.stringify({title:'草稿缺陷',description:'草稿复现步骤'}));state.bug_projects=[{id:1,name:'项目甲'}];state.bug_modules=[];state.bug_users=[{id:2,name:'张三',role:'dev'}];",context);
  vm.runInContext("openBugForm(null,false)",context);
  assert(get('modalbody').innerHTML.includes('草稿缺陷'));
  assert(get('modalbody').innerHTML.includes('草稿复现步骤'));
  assert(get('modalbody').innerHTML.includes('已恢复上次未提交草稿'));

  // Sliding session refresh calls /api/auth/refresh when remaining lifetime enters renewal window
  let refreshCalled=null;
  const nowSec=Math.floor(Date.now()/1000);
  context.fetch=async(url,options)=>{refreshCalled={url,method:options.method,auth:options.headers.Authorization};return {ok:true,json:async()=>({ok:true,expires_in:7200,expires_at:nowSec+7200})}};
  vm.runInContext(`expiredPrompt=false;lastRefreshAttempt=0;refreshingToken=false;state.user={id:2,name:'张三',role:'dev',must_change_password:false};saveAuth({token:'sliding-tok',expires_in:7200,expires_at:${nowSec+300}});`,context);
  await vm.runInContext('maybeRefreshSession()',context);
  assert.equal(refreshCalled.url,'/api/auth/refresh');
  assert.equal(refreshCalled.method,'POST');
  assert.equal(refreshCalled.auth,'Bearer sliding-tok');
  assert(vm.runInContext('tokenExpiresAt',context)>=nowSec+7190);

  // Lightweight notification polling targets /api/notifications (not /api/data)
  let polledIntervalFn=null,polledUrl=null;
  context.setInterval=fn=>{polledIntervalFn=fn;return 99};
  context.fetch=async url=>{polledUrl=url;return {ok:true,json:async()=>({notifications:[{id:99,title:'新通知',scope_name:'全部',starts_at:0,due_at:nowSec+3600,status:'汇报中',note:'',read_at:null,pending_count:1,submitted_count:0,required_count:1,overdue_count:0,items:[]}],report_requests:[],weekly_notifications:[],weekly_requests:[]})}};
  vm.runInContext("notificationTimer=null;state.notifications=[];state.weekly_notifications=[];$('modal').style.display='none';startNotificationPolling()",context);
  assert(typeof polledIntervalFn==='function');
  await polledIntervalFn();
  assert.equal(polledUrl,'/api/notifications');
  assert.equal(get('unreadBadge').textContent,1);

  // '/' shortcut focuses active view search input while Escape still never closes edit modal
  let searchFocused=false;
  get('bugSearch').focus=()=>{searchFocused=true};
  get('app').style.display='block';
  get('modal').style.display='none';
  context.document.body.dataset.view='bugs';
  for(const handler of documentHandlers.get('keydown')||[])handler({key:'/',target:{tagName:'BODY'},preventDefault(){}});
  assert(searchFocused);

  // Logout / showLogin clears all local drafts for multi-user shared workstation safety
  vm.runInContext('showLogin()',context);
  assert.equal(vm.runInContext("readDraft('weekly.88')",context),null);
  assert.equal(vm.runInContext("readDraft('bug.new')",context),null);
  console.log('PASS: Wave 2 UX (password visibility toggle, draft auto-save/clear, sliding token refresh, lightweight /api/notifications polling, and / search shortcut).');

  // Wave 3 UX: live password checklist, char counters, clear-draft buttons, Ctrl+Enter submit, refresh button, modal focus restore
  vm.runInContext("state.user={id:1,name:'管理员',role:'admin',roles:['admin']};state.users=[state.user];changeOwnPassword()",context);
  assert(get('modalbody').innerHTML.includes('id="changePwChecklist"'));
  assert(get('changePwChecklist').innerHTML.includes('○ 8–64位且不含空格'));
  vm.runInContext("renderPasswordStrength('Strong123!','changePwChecklist')",context);
  assert(get('changePwChecklist').innerHTML.includes('✓ 8–64位且不含空格'));
  assert(get('changePwChecklist').innerHTML.includes('✓ 包含字母与数字'));
  assert(get('changePwChecklist').innerHTML.includes('✓ 包含特殊字符'));
  vm.runInContext("editUser(1)",context);
  assert(get('modalbody').innerHTML.includes('id="accountPwChecklist"'));

  // Live character counters (normal -> near -> limit)
  get('progressNoteInput').value='a'.repeat(10);
  vm.runInContext("updateCharCounter('progressNoteInput','progressNoteCounter',200)",context);
  assert.equal(get('progressNoteCounter').textContent,'10 / 200');
  assert(!get('progressNoteCounter').classList.values.has('near'));
  get('progressNoteInput').value='a'.repeat(175);
  vm.runInContext("updateCharCounter('progressNoteInput','progressNoteCounter',200)",context);
  assert.equal(get('progressNoteCounter').textContent,'175 / 200');
  assert(get('progressNoteCounter').classList.values.has('near'));
  get('progressNoteInput').value='a'.repeat(200);
  vm.runInContext("updateCharCounter('progressNoteInput','progressNoteCounter',200)",context);
  assert.equal(get('progressNoteCounter').textContent,'200 / 200');
  assert(get('progressNoteCounter').classList.values.has('limit'));

  // One-click clear-draft button in weekly report & new bug modals
  vm.runInContext("state.weekly_notifications=[{id:89,title:'第11周周报',due_at:Math.floor(Date.now()/1000)+3600,content:'原始周报'}];saveDraft('weekly.89','未提交草稿内容');",context);
  context.fetch=async()=>({ok:true,json:async()=>({ok:true})});
  vm.runInContext('load=async()=>{}',context);
  await vm.runInContext('fillWeekly(89)',context);
  assert(get('modalbody').innerHTML.includes('id="clearWeeklyDraft"'));
  assert(get('modalbody').innerHTML.includes('id="weeklyContentCounter"'));
  get('weeklyContent').value='未提交草稿内容';
  vm.runInContext("$('clearWeeklyDraft').onclick()",context);
  assert.equal(vm.runInContext("readDraft('weekly.89')",context),null);
  assert.equal(get('weeklyContent').value,'原始周报');
  assert.equal(get('toast').textContent,'草稿已清空');

  vm.runInContext("saveDraft('bug.new', JSON.stringify({title:'草稿标题',description:'草稿说明'}));state.bug_projects=[{id:1,name:'项目甲'}];state.bug_modules=[];state.bug_users=[{id:2,name:'张三',role:'dev'}];openBugForm(null,false);",context);
  assert(get('modalbody').innerHTML.includes('id="clearBugDraft"'));
  assert(get('modalbody').innerHTML.includes('id="bugDescriptionCounter"'));
  get('bugTitleInput').value='草稿标题';get('bugDescription').value='草稿说明';
  vm.runInContext("$('clearBugDraft').onclick()",context);
  assert.equal(vm.runInContext("readDraft('bug.new')",context),null);
  assert.equal(get('bugTitleInput').value,'');
  assert.equal(get('bugDescription').value,'');
  assert.equal(get('bugDescriptionCounter').textContent,'0 / 2000');

  // Ctrl+Enter / Cmd+Enter submits open modal form
  let shortcutSubmitted=false;
  vm.runInContext("openModal('快捷键测试','<input id=\"scInput\">');$('taskForm').onsubmit=e=>{e.preventDefault();shortcutSubmitted=true};",context);
  context.shortcutSubmitted=false;
  vm.runInContext("$('taskForm').onsubmit=e=>{e.preventDefault();shortcutSubmitted=true};",context);
  for(const handler of documentHandlers.get('keydown')||[])handler({key:'Enter',ctrlKey:true,preventDefault(){}});
  assert.equal(context.shortcutSubmitted,true);

  // In-app workspace refresh button reloads data and notifies user
  let workspaceLoaded=false;
  context.markWorkspaceLoaded=()=>{workspaceLoaded=true};
  vm.runInContext("load=async()=>{markWorkspaceLoaded()};workspaceRefreshing=false;",context);
  await vm.runInContext("$('refreshWorkspace').onclick()",context);
  assert.equal(workspaceLoaded,true);
  assert.equal(get('toast').textContent,'数据已刷新');
  assert.equal(get('refreshWorkspace').disabled,false);

  // Accessible modal focus save/restore on openModal / closeModal
  let triggerRestored=false;
  const triggerBtn=Object.assign(element(),{isConnected:true,focus(){triggerRestored=true}});
  context.document.activeElement=triggerBtn;
  vm.runInContext("$('modal').style.display='none';openModal('焦点测试','<input id=\"focusInput\">');",context);
  assert.equal(get('modal').style.display,'grid');
  vm.runInContext("closeModal()",context);
  assert.equal(get('modal').style.display,'none');
  assert.equal(triggerRestored,true);
  console.log('PASS: Wave 3 UX (live password checklist, char counters, clear-draft buttons, Ctrl+Enter submit, workspace refresh button, and modal focus restore).');

  // Wave 4 UX: spreadsheet-style defect quick-add, status/mine pill tabs, dev chips, save-and-continue, 1-click pass without double confirm, deep link, and defect Excel export
  vm.runInContext(`
    state.user={id:5,name:'测试人员',role:'test',roles:['test']};
    state.bug_projects=[{id:1,name:'项目甲'},{id:2,name:'项目乙'}];
    state.bug_modules=[{id:11,project_id:1,name:'账号模块'}];
    state.bug_users=[{id:2,name:'张三',role:'dev',roles:['dev']},{id:4,name:'李四',role:'dev',roles:['dev']},{id:5,name:'测试人员',role:'test',roles:['test']}];
    state.bugs=[
      {id:10,project_id:1,module_id:11,title:'活跃缺陷',description:'',severity:'严重',status:'待验证',resolution:'已修复，提交待验证',due_date:null,image_count:2,created_by:5,created_at:'2026-10-26T10:00:00',updated_at:'2026-10-26T11:00:00',assignees:[{id:2,name:'张三',role:'研发人员',assignment_role:'developer'},{id:5,name:'测试人员',role:'测试人员',assignment_role:'tester'}],can_edit:true,can_process:true,can_develop:false,can_close:true,can_delete:false},
      {id:11,project_id:2,module_id:null,title:'历史关闭缺陷',description:'已关说明',severity:'一般',status:'已关闭',resolution:'验收通过',due_date:null,image_count:0,created_by:1,created_at:'2026-10-25T10:00:00',updated_at:'2026-10-25T12:00:00',assignees:[{id:4,name:'李四',role:'研发人员',assignment_role:'developer'}],can_edit:false,can_process:false,can_develop:false,can_close:true,can_delete:false}
    ];
    bugStatusTab='open';bugMineOnly=false;
    renderBugs();
  `,context);
  // Default '未关闭' tab hides closed bugs, renders counts, latest resolution, clickable title, image pill, and copy button
  assert(get('bugRows').innerHTML.includes('活跃缺陷'));
  assert(!get('bugRows').innerHTML.includes('历史关闭缺陷'));
  assert(get('bugRows').innerHTML.includes('已修复，提交待验证'));
  assert(get('bugRows').innerHTML.includes('previewBugListImages(10)'));
  assert(get('bugRows').innerHTML.includes('copyBugLink(10)'));
  assert(get('bugStatusTabs').innerHTML.includes('未关闭'));
  assert(get('bugStatusTabs').innerHTML.includes('已关闭'));
  // Switching to '' ('全部') shows closed bugs; mine toggle filters to user-related bugs
  vm.runInContext("setBugStatusTab('')",context);
  assert(get('bugRows').innerHTML.includes('历史关闭缺陷'));
  vm.runInContext('toggleBugMineOnly()',context);
  assert(get('bugRows').innerHTML.includes('活跃缺陷'));
  assert(!get('bugRows').innerHTML.includes('历史关闭缺陷'));
  vm.runInContext('resetBugFilters()',context);
  assert.equal(vm.runInContext('bugStatusTab',context),'open');
  assert.equal(vm.runInContext('bugMineOnly',context),false);

  // Inline quick-add submits with empty description, persists last selection, and keeps modal closed
  let quickReq=null;
  context.fetch=async(url,options)=>{quickReq={url,body:JSON.parse(options.body)};return {ok:true,json:async()=>({ok:true,id:12})}};
  vm.runInContext("load=async()=>{};$('bugQuickProject').value='1';$('bugQuickModule').value='11';$('bugQuickTitle').value='按钮错位';$('bugQuickDev').value='2';$('bugQuickSeverity').value='严重';",context);
  await vm.runInContext('submitQuickBug()',context);
  assert.equal(quickReq.url,'/api/bugs');
  assert.equal(quickReq.body.title,'按钮错位');
  assert.equal(quickReq.body.description,'');
  assert.deepEqual(quickReq.body.developers,['2']);
  assert.equal(get('bugQuickTitle').value,'');
  assert.equal(get('toast').textContent,'缺陷已快速录入');

  // New bug modal remembers last project/module/dev, shows dev chips + drag-drop zone + save-and-continue
  vm.runInContext('openBugForm(null,false)',context);
  assert(get('modalbody').innerHTML.includes('bug-dev-chip'));
  assert(get('modalbody').innerHTML.includes('value="2" checked'));
  assert(get('modalbody').innerHTML.includes('id="bugImageDropzone"'));
  assert(!get('saveAndContinueBug').classList.values.has('hide'));
  let contReq=null;
  context.fetch=async(url,options)=>{contReq={url,body:JSON.parse(options.body)};return {ok:true,json:async()=>({ok:true,id:13})}};
  const contForm=element();
  contForm.data={project_id:'1',module_id:'11',title:'连续录入测试',description:'',severity:'一般',due_date:'',developers:['2']};
  contForm.reportValidity=()=>true;
  context.contForm=contForm;
  vm.runInContext("$('taskForm').data=contForm.data;$('taskForm').reportValidity=()=>true;",context);
  await vm.runInContext('$("saveAndContinueBug").onclick()',context);
  assert.equal(contReq.url,'/api/bugs');
  assert.equal(contReq.body.title,'连续录入测试');
  assert.equal(get('modal').style.display,'grid'); // Stays open for continuous creation!
  assert.equal(get('toast').textContent,'缺陷已保存，可继续新建');

  // 1-click verification pass submits directly without double confirmation, while reject requires reason
  let verifyReq=null;
  context.fetch=async(url,options)=>{verifyReq={url,body:JSON.parse(options.body)};return {ok:true,json:async()=>({ok:true,id:10})}};
  vm.runInContext("openBugForm(state.bugs[0],true);$('bugResolution').value='';",context);
  assert(get('modalbody').innerHTML.includes("quickBugTransition(10,'已关闭')"));
  assert(get('modalbody').innerHTML.includes('bug-phrase-chip'));
  await vm.runInContext("quickBugTransition(10,'已驳回')",context);
  assert.equal(verifyReq,null);
  assert.equal(get('bugError').textContent,'请填写驳回原因说明');
  await vm.runInContext("quickBugTransition(10,'已关闭')",context);
  assert.equal(verifyReq.url,'/api/bugs/10');
  assert.equal(verifyReq.body.status,'已关闭');
  assert.equal(get('modal').style.display,'none');
  assert.equal(get('toast').textContent,'已验收通过并关闭');

  // Deep link #bugs/10 routes to bugs view and fetches /api/bugs/10
  let deepLinkUrl=null;
  context.fetch=async url=>{deepLinkUrl=url;return {ok:true,json:async()=>vm.runInContext('state.bugs[0]',context)}};
  context.location.hash='#bugs/10';
  vm.runInContext("lastOpenedBugRoute='';syncView()",context);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(get('pageTitle').textContent,'缺陷管理');
  assert.equal(deepLinkUrl,'/api/bugs/10');

  // Authenticated defect Excel export downloads .xlsx and handles 401 expiry
  let bugExportReq=null,bugDownloaded=false;
  context.URL={createObjectURL(blob){assert.equal(blob,'bugs-xlsx');return 'blob:bugs'},revokeObjectURL(){}};
  context.document.createElement=()=>({click(){bugDownloaded=true},remove(){}});
  context.document.body.appendChild=()=>{};
  context.fetch=async(url,options)=>{bugExportReq={url,options};return {ok:true,blob:async()=>'bugs-xlsx'}};
  vm.runInContext("expiredPrompt=false;authToken='bug-tok';bugExporting=false;bugStatusTab='open';",context);
  await vm.runInContext('exportBugs()',context);
  assert.equal(bugExportReq.url,'/api/bugs/export');
  assert.equal(bugExportReq.options.headers.Authorization,'Bearer bug-tok');
  assert.deepEqual(JSON.parse(bugExportReq.options.body),{bug_ids:[10]});
  assert(bugDownloaded);
  context.fetch=async()=>({ok:false,status:401,json:async()=>({error:'请先登录'})});
  await vm.runInContext('exportBugs()',context);
  assert.equal(get('sessionExpired').style.display,'grid');
  console.log('PASS: Wave 4 defect UX (default open tab, mine toggle, inline quick-add, dev chips, save-and-continue, 1-click pass without double confirm, #bugs/:id deep link, and defect Excel export).');

  // Wave 5 UX: top-level global project switcher, 3-checkbox direct severity, and hierarchical module tree + YAML import/export
  context.document.createElement = () => element();
  vm.runInContext(`
    expiredPrompt=false;
    state.user={id:5,name:'测试人员',role:'test',roles:['test']};
    state.projects=[{id:1,name:'电商中台',description:''},{id:2,name:'客服系统',description:''},{id:3,name:'默认项目',description:''}];
    state.bug_projects=[...state.projects];
    state.modules=[
      {id:101,project_id:1,parent_id:null,sort_order:1,name:'订单中心',label:'订单中心',depth:0,description:'订单核心'},
      {id:102,project_id:1,parent_id:101,sort_order:1,name:'订单中心 / 订单列表',label:'订单列表',depth:1,description:''},
      {id:103,project_id:1,parent_id:102,sort_order:1,name:'订单中心 / 订单列表 / 退款售后',label:'退款售后',depth:2,description:''},
      {id:201,project_id:2,parent_id:null,sort_order:1,name:'工单系统',label:'工单系统',depth:0,description:''}
    ];
    state.bug_modules=[...state.modules];
    state.tasks=[
      {id:31,title:'订单重构',project_id:1,module_id:102,description:'',status:'进行中',start_date:'2026-10-01',end_date:'2026-11-01',progress:40,assignees:[{id:5,name:'测试人员',role:'验收人'}],updates:[{id:1,name:'张三',percent:40,note:'订单进度',update_date:'2026-10-26',created_at:'2026-10-26T10:00:00'}]},
      {id:32,title:'客服接入',project_id:2,module_id:201,description:'',status:'进行中',start_date:'2026-10-01',end_date:'2026-11-01',progress:70,assignees:[{id:5,name:'测试人员',role:'验收人'}],updates:[{id:2,name:'李四',percent:70,note:'客服进度',update_date:'2026-10-26',created_at:'2026-10-26T11:00:00'}]}
    ];
    state.bugs=[
      {id:51,project_id:1,module_id:103,title:'退款按钮报错',description:'',severity:'严重',status:'待处理',resolution:'',due_date:null,image_count:0,created_by:5,created_at:'2026-10-26T10:00:00',updated_at:'2026-10-26T10:00:00',assignees:[{id:2,name:'张三',role:'研发人员'}],can_edit:true,can_process:true,can_develop:false,can_close:true,can_delete:false},
      {id:52,project_id:2,module_id:201,title:'工单搜索超时',description:'',severity:'一般',status:'待处理',resolution:'',due_date:null,image_count:0,created_by:5,created_at:'2026-10-26T10:00:00',updated_at:'2026-10-26T10:00:00',assignees:[{id:2,name:'张三',role:'研发人员'}],can_edit:true,can_process:true,can_develop:false,can_close:true,can_delete:false}
    ];
    activeProjectId='';
    $('search').value='';$('recordSearch').value='';$('recordTask').value='';$('filter').value='全部';$('moduleFilter').value='';
    localStorage.setItem(activeProjectKey(),'');
    initActiveProjectOnLoad();
    render();
  `,context);
  // Auto-selects first real project (ignoring 默认项目), scopes tasks/records/bugs, and hides project dropdown in quick-add & new-bug/new-task forms
  assert.equal(vm.runInContext('activeProjectId',context),'1');
  assert.equal(get('globalProjectSelect').value,'1');
  assert(get('tasks').innerHTML.includes('订单重构'));
  assert(!get('tasks').innerHTML.includes('客服接入'));
  assert(get('records').innerHTML.includes('订单进度'));
  assert(!get('records').innerHTML.includes('客服进度'));
  assert(get('bugRows').innerHTML.includes('退款按钮报错'));
  assert(!get('bugRows').innerHTML.includes('工单搜索超时'));
  assert(get('bugQuickProject').classList.values.has('hide'));
  assert(get('bugQuickSeverityGroup').innerHTML.includes('name="quick_severity"'));
  assert(get('bugQuickSeverityGroup').innerHTML.includes('bug-sev-chip'));
  assert(get('bugQuickModule').innerHTML.includes('└ 订单列表'));
  assert(get('bugQuickModule').innerHTML.includes('└ 退款售后'));

  // Clicking 3-check severity chip in quick-add syncs hidden #bugQuickSeverity
  vm.runInContext("syncSeverityGroup({name:'quick_severity',value:'轻微',checked:true})",context);
  assert.equal(get('bugQuickSeverity').value,'轻微');

  // New bug modal uses hidden project_id (no project <select>), 3 direct severity radio checkboxes (no severity <select>), indented modules, and inline module manager button
  vm.runInContext('openBugForm(null,false)',context);
  const newBugHtml=get('modalbody').innerHTML;
  assert(newBugHtml.includes('type="hidden" name="project_id" value="1"'));
  assert(!newBugHtml.includes('<select name="project_id"'));
  assert(!newBugHtml.includes('<select name="severity"'));
  assert(newBugHtml.includes('type="radio" name="severity" value="严重"'));
  assert(newBugHtml.includes('type="radio" name="severity" value="一般"'));
  assert(newBugHtml.includes('type="radio" name="severity" value="轻微"'));
  assert(newBugHtml.includes('└ 订单列表'));
  assert(newBugHtml.includes('openCurrentBugModuleManager()'));

  // New task modal opened via button also uses current global project with no project dropdown
  vm.runInContext("state.user={id:1,name:'管理员',role:'admin',roles:['admin']};$('newTask').onclick()",context);
  assert(get('modalbody').innerHTML.includes('type="hidden" id="taskProjectSelect" name="project_id" value="1"'));
  assert(get('modalbody').innerHTML.includes('当前项目：<b>电商中台</b>'));

  // Switching global project to 2 scopes workspace to Project 2 and resetting filters keeps active project
  vm.runInContext("state.user={id:5,name:'测试人员',role:'test',roles:['test']};setGlobalProject('2')",context);
  assert.equal(vm.runInContext('activeProjectId',context),'2');
  assert(get('bugRows').innerHTML.includes('工单搜索超时'));
  assert(!get('bugRows').innerHTML.includes('退款按钮报错'));
  assert(get('tasks').innerHTML.includes('客服接入'));
  vm.runInContext('resetBugFilters();resetTaskFilters()',context);
  assert.equal(get('bugProjectFilter').value,'2');
  assert.equal(get('projectFilter').value,'2');
  assert.equal(get('toast').textContent,'当前项目：客服系统');

  // Hierarchical module maintenance modal (tree & YAML tabs) + client-side YAML parser validation + import API submission
  const parsedOk=vm.runInContext("parseModuleYamlPreview('# 示例\\n系统管理:\\n  - 菜单管理: 配置菜单\\n  - 角色权限: [新增, 编辑]\\n订单中心:\\n- 列表\\n')",context);
  assert.equal(parsedOk.ok,true);
  assert.equal(parsedOk.items.length,7);
  assert.equal(parsedOk.items[3].path,'系统管理 / 角色权限 / 新增');
  assert.equal(parsedOk.items[6].path,'订单中心 / 列表');
  const parsedSlashErr=vm.runInContext("parseModuleYamlPreview('A/B:\\n  - 子项')",context);
  assert.equal(parsedSlashErr.ok,false);
  assert(parsedSlashErr.error.includes('第 1 行'));
  const parsedDupErr=vm.runInContext("parseModuleYamlPreview('订单:\\n  - 列表\\n  - 列表')",context);
  assert.equal(parsedDupErr.ok,false);
  assert(parsedDupErr.error.includes('重复'));

  vm.runInContext("manageModules(1,'tree')",context);
  assert(get('modalTitle').textContent.includes('电商中台'));
  assert(get('modalbody').innerHTML.includes('editModule(1,null,101)'));
  assert(get('modalbody').innerHTML.includes('退款售后'));

  // Plain dev sees read-only module tree (no + 子模块 / 删除 buttons)
  vm.runInContext("state.user={id:2,name:'张三',role:'dev',roles:['dev']};manageModules(1,'tree')",context);
  assert(!get('modalbody').innerHTML.includes('deleteModule('));
  assert(!get('modalbody').innerHTML.includes('＋ 新建顶级模块'));

  // Tester switches to YAML tab, sees live preview, and imports via POST /api/projects/1/modules/import
  let importReq=null;
  context.fetch=async(url,options)=>{importReq={url,body:JSON.parse(options.body)};return {ok:true,json:async()=>({ok:true,created:2,updated:1,deleted:0,total:3})}};
  vm.runInContext("state.user={id:5,name:'测试人员',role:'test',roles:['test']};load=async()=>{};manageModules(1,'yaml');$('moduleYamlInput').value='订单中心:\\n  - 订单列表\\n  - 发票管理\\n';refreshModuleYamlPreview();",context);
  assert(get('moduleYamlPreview').innerHTML.includes('发票管理'));
  const importForm=element();importForm.data={yaml_mode:'replace'};
  context.importEvent={preventDefault(){},target:importForm};
  await vm.runInContext("$('taskForm').onsubmit(importEvent)",context);
  assert.equal(importReq.url,'/api/projects/1/modules/import');
  assert.equal(importReq.body.mode,'replace');
  assert(importReq.body.yaml.includes('发票管理'));
  assert(get('toast').textContent.includes('新增 2'));

  // Mobile responsiveness: off-canvas phone drawer, collapsible quick-add bar, safe-area viewport, and responsive module depth
  assert(html.includes('viewport-fit=cover'));
  assert(html.includes('id="mobileMenuToggle"'));
  assert(html.includes('id="bugQuickToggle"'));
  assert(html.includes('@media(max-width:540px)'));
  assert(html.includes('var(--mod-depth,0)*12px'));
  vm.runInContext("toggleSidebar(true)",context);
  assert.equal(get('mobileMenuToggle')['aria-expanded'],'false');
  vm.runInContext("$('mobileMenuToggle').onclick()",context);
  assert.equal(get('mobileMenuToggle')['aria-expanded'],'true');
  assert(!context.document.body.classList.values.has('sidebar-collapsed'));
  get('bugQuickAdd').classList.add('mobile-collapsed');
  vm.runInContext("$('bugQuickToggle').onclick()",context);
  assert(!get('bugQuickAdd').classList.values.has('mobile-collapsed'));
  assert.equal(get('bugQuickToggle')['aria-expanded'],'true');
  vm.runInContext("$('bugQuickToggle').onclick()",context);
  assert(get('bugQuickAdd').classList.values.has('mobile-collapsed'));
  assert.equal(get('bugQuickToggle')['aria-expanded'],'false');
  console.log('PASS: Wave 5 UX (top-level global project switcher, 3-checkbox direct severity, hierarchical module dropdowns, tree CRUD, YAML import/export, and mobile responsiveness).');
})().catch(error=>{console.error(error);process.exitCode=1});
