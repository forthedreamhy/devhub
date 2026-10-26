"""Dependency-free XLSX export for the lightweight server's weekly reports."""
import collections
import io
import re
import unicodedata
import zipfile
from xml.etree import ElementTree as ET

import weekly

NS = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
ET.register_namespace('', NS)


def node(parent, name, attrs=None, text=None):
    result = ET.SubElement(parent, '{'+NS+'}'+name, attrs or {})
    result.text = text
    return result


def column(index):
    name = ''
    while index:
        index, digit = divmod(index-1, 26)
        name = chr(65+digit)+name
    return name


def clean_text(value):
    # XML 1.0 control characters cannot occur in worksheet XML.
    return ''.join(c for c in str(value).replace('\r\n', '\n').replace('\r', '\n')
                   if c in '\t\n' or 0x20 <= ord(c) <= 0xD7FF or 0xE000 <= ord(c) <= 0xFFFD or 0x10000 <= ord(c) <= 0x10FFFF)


def chunks(value, width=40, max_lines=18):
    """Split without losing characters, respecting Excel's maximum row height."""
    value = clean_text(value)
    result = []; start = 0; lines = 1; used = 0
    for index, char in enumerate(value):
        size = 4 if char == '\t' else 2 if unicodedata.east_asian_width(char) in ('W', 'F') else 1
        next_line = char == '\n' or used+size > width
        if next_line and lines == max_lines:
            # Keep a newline with the previous fragment, so joining is lossless.
            end = index+1 if char == '\n' else index
            result.append((value[start:end], lines))
            start = end; lines = 1; used = 0 if char == '\n' else size
        elif next_line:
            lines += 1; used = 0 if char == '\n' else size
        else:
            used += size
    if start < len(value) or not result: result.append((value[start:], lines))
    return result


def snapshot(db, ids):
    if not isinstance(ids, list) or not ids or len(ids) > 100 or any(type(i) is not int or i <= 0 for i in ids):
        raise ValueError('请选择 1–100 个有效的周报任务')
    reports = []
    for request_id in dict.fromkeys(ids):
        report = weekly.detail(db, request_id)
        if report is None: raise LookupError('所选周报任务不存在，请刷新后重试')
        if not report['entries'] or any(e['submitted_at'] is None or not e['content'].strip() for e in report['entries']):
            raise ValueError('周报“'+report['title']+'”尚未全部填写完成，无法导出')
        reports.append(report)
    return sorted(reports, key=lambda r: (r['week_start'], r['week_end'], r['id']))


def styles():
    root = ET.Element('{'+NS+'}styleSheet')
    fonts = node(root, 'fonts', {'count':'2'})
    for bold, color in ((False,'FF263C32'), (True,'FFFFFFFF')):
        f = node(fonts,'font'); node(f,'sz',{'val':'12'}); node(f,'color',{'rgb':color}); node(f,'name',{'val':'Microsoft YaHei'})
        if bold: node(f,'b')
    fills = node(root,'fills',{'count':'5'})
    for pattern, color in (('none',None),('gray125',None),('solid','FF425D4C'),('solid','FFF1F5EF'),('solid','FFE5EDE2')):
        p = node(node(fills,'fill'),'patternFill',{'patternType':pattern})
        if color: node(p,'fgColor',{'rgb':color}); node(p,'bgColor',{'indexed':'64'})
    borders = node(root,'borders',{'count':'3'})
    for color in (None,'FFD6DFD5','FFFFFFFF'):
        border = node(borders,'border')
        for edge in ('left','right','top','bottom'):
            side = node(border,edge,{'style':'thin'} if color else {})
            if color: node(side,'color',{'rgb':color})
        node(border,'diagonal')
    node(node(root,'cellStyleXfs',{'count':'1'}),'xf',{'numFmtId':'0','fontId':'0','fillId':'0','borderId':'0'})
    xfs = node(root,'cellXfs',{'count':'5'})
    for font, fill, border, horizontal, vertical in ((0,0,0,'left','top'),(1,2,2,'center','center'),(0,0,1,'left','top'),(0,3,1,'left','top'),(0,4,1,'center','center')):
        xf = node(xfs,'xf',{'numFmtId':'0','fontId':str(font),'fillId':str(fill),'borderId':str(border),'xfId':'0','applyAlignment':'1','applyFont':'1','applyFill':'1','applyBorder':'1'})
        node(xf,'alignment',{'horizontal':horizontal,'vertical':vertical,'wrapText':'1','indent':'1'})
    node(node(root,'cellStyles',{'count':'1'}),'cellStyle',{'name':'Normal','xfId':'0','builtinId':'0'})
    return ET.tostring(root,encoding='utf-8',xml_declaration=True)


def build(reports):
    people = {e['user_id']: e for r in reports for e in r['entries']}
    ids = sorted(people)
    if len(ids) > 16383: raise ValueError('人员数量超过 Excel 列数限制')
    duplicates = collections.Counter(e['name'] for e in people.values())
    headers = ['日期']+[people[i]['name']+('（'+people[i]['username']+'）' if duplicates[people[i]['name']]>1 else '') for i in ids]
    sheet = ET.Element('{'+NS+'}worksheet')
    views = node(sheet,'sheetViews'); view = node(views,'sheetView',{'workbookViewId':'0','showGridLines':'0','zoomScale':'85'})
    node(view,'pane',{'xSplit':'1','ySplit':'1','topLeftCell':'B2','activePane':'bottomRight','state':'frozen'})
    node(view,'selection',{'pane':'bottomRight','activeCell':'B2','sqref':'B2'})
    node(sheet,'sheetFormatPr',{'defaultRowHeight':'24'})
    cols = node(sheet,'cols')
    node(cols,'col',{'min':'1','max':'1','width':'26','customWidth':'1'})
    node(cols,'col',{'min':'2','max':str(len(headers)),'width':'46','customWidth':'1'})
    data = node(sheet,'sheetData'); row_number = 0

    def write(values, height, style):
        nonlocal row_number
        row_number += 1
        row = node(data,'row',{'r':str(row_number),'ht':str(height),'customHeight':'1'})
        for col, value in enumerate(values,1):
            cell = node(row,'c',{'r':column(col)+str(row_number),'s':str(1 if row_number==1 else 4 if col==1 else style),'t':'inlineStr'})
            # Escape literal OOXML escape sequences; formula-looking reports stay text.
            text = re.sub(r'_x([0-9A-Fa-f]{4})_',r'_x005F_x\1_',clean_text(value))
            node(node(cell,'is'),'t',{'{http://www.w3.org/XML/1998/namespace}space':'preserve'},text)

    header_lines = max(n for header in headers for _, n in chunks(header, max_lines=1000))
    write(headers,max(42,min(409,header_lines*21+14)),1)
    for index, report in enumerate(reports):
        entries = {e['user_id']: chunks(e['content']) for e in report['entries']}
        count = max(len(c) for c in entries.values())
        for part in range(count):
            label = report['week_start']+'\n至 '+report['week_end']
            cells = [label]; lines = max(n for _, n in chunks(label,width=22,max_lines=10000))
            for uid in ids:
                content = entries.get(uid, [('未下发',1)])
                text, line_count = content[part] if part<len(content) else ('',1)
                cells.append(text); lines = max(lines,line_count)
            write(cells,min(409, max(100,lines*21+18)),2 if index%2==0 else 3)
    node(sheet,'printOptions',{'horizontalCentered':'1'})
    node(sheet,'pageMargins',{'left':'0.3','right':'0.3','top':'0.4','bottom':'0.4','header':'0.15','footer':'0.15'})
    # At most three people per landscape page; keep text at a readable scale.
    node(sheet,'pageSetup',{'paperSize':'9','orientation':'landscape','scale':'85'})
    footer = node(sheet,'headerFooter'); node(footer,'oddFooter',text='DevHub  周报汇总&C&[Page] / &[Pages]')
    if len(ids)>3:
        breaks = list(range(4,len(headers),3)); col_breaks = node(sheet,'colBreaks',{'count':str(len(breaks)),'manualBreakCount':str(len(breaks))})
        for col in breaks: node(col_breaks,'brk',{'id':str(col),'min':'0','max':'1048575','man':'1'})
    workbook = '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="'+NS+'" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><bookViews><workbookView/></bookViews><sheets><sheet name="周报汇总" sheetId="1" r:id="rId1"/></sheets><definedNames><definedName name="_xlnm.Print_Titles" localSheetId="0">\'周报汇总\'!$1:$1,\'周报汇总\'!$A:$A</definedName><definedName name="_xlnm.Print_Area" localSheetId="0">\'周报汇总\'!$A$1:$'+column(len(headers))+'$'+str(row_number)+'</definedName></definedNames></workbook>'
    package_ns = 'http://schemas.openxmlformats.org/package/2006/relationships'
    output = io.BytesIO()
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>')
        archive.writestr('_rels/.rels','<Relationships xmlns="'+package_ns+'"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        archive.writestr('xl/workbook.xml',workbook)
        archive.writestr('xl/_rels/workbook.xml.rels','<Relationships xmlns="'+package_ns+'"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
        archive.writestr('xl/styles.xml',styles())
        archive.writestr('xl/worksheets/sheet1.xml',ET.tostring(sheet,encoding='utf-8',xml_declaration=True))
    return output.getvalue()
