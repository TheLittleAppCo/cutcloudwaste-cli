"""PDF Report Generator for AWS Audit Results."""

import logging
import os
import stat
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, HRFlowable
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

from ..auditors.base import Finding, Severity

logger = logging.getLogger(__name__)


class PDFReportGenerator:
    """Generates PDF reports from audit findings."""
    
    # Brand colors
    BRAND_GREEN = colors.HexColor('#10b981')
    BRAND_DARK = colors.HexColor('#0f172a')
    BRAND_GRAY = colors.HexColor('#64748b')
    BRAND_LIGHT = colors.HexColor('#f8fafc')
    
    SEVERITY_COLORS = {
        Severity.CRITICAL: colors.HexColor('#dc2626'),
        Severity.HIGH: colors.HexColor('#f59e0b'),
        Severity.MEDIUM: colors.HexColor('#eab308'),
        Severity.LOW: colors.HexColor('#22c55e'),
        Severity.INFO: colors.HexColor('#3b82f6'),
    }
    
    def __init__(self, output_path: str):
        """
        Initialize the PDF generator.
        
        Args:
            output_path: Path to save the PDF report
        """
        self.output_path = Path(output_path)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
    
    def _setup_custom_styles(self):
        """Set up custom paragraph styles."""
        self.styles.add(ParagraphStyle(
            name='Title',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=self.BRAND_DARK,
            spaceAfter=20,
            alignment=TA_CENTER,
        ))
        
        self.styles.add(ParagraphStyle(
            name='SectionHeading',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=self.BRAND_DARK,
            spaceBefore=20,
            spaceAfter=10,
        ))
        
        self.styles.add(ParagraphStyle(
            name='SubHeading',
            parent=self.styles['Heading3'],
            fontSize=12,
            textColor=self.BRAND_GRAY,
            spaceBefore=10,
            spaceAfter=5,
        ))
        
        self.styles.add(ParagraphStyle(
            name='BodyText',
            parent=self.styles['Normal'],
            fontSize=10,
            textColor=self.BRAND_DARK,
            spaceBefore=5,
            spaceAfter=5,
        ))
        
        self.styles.add(ParagraphStyle(
            name='CenterText',
            parent=self.styles['Normal'],
            fontSize=10,
            alignment=TA_CENTER,
        ))
        
        self.styles.add(ParagraphStyle(
            name='BigNumber',
            parent=self.styles['Normal'],
            fontSize=36,
            textColor=self.BRAND_GREEN,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold',
        ))
    
    def generate(
        self,
        findings: List[Finding],
        account_id: Optional[str] = None,
        regions_scanned: Optional[List[str]] = None,
        company_name: Optional[str] = None,
    ) -> str:
        """
        Generate PDF report from findings.
        
        Args:
            findings: List of audit findings
            account_id: AWS account ID (masked)
            regions_scanned: List of regions that were scanned
            company_name: Client company name
            
        Returns:
            Path to generated PDF
        """
        doc = SimpleDocTemplate(
            str(self.output_path),
            pagesize=letter,
            rightMargin=0.75*inch,
            leftMargin=0.75*inch,
            topMargin=0.75*inch,
            bottomMargin=0.75*inch,
        )
        
        story = []
        
        # Title page
        story.extend(self._create_title_page(
            findings, account_id, regions_scanned, company_name
        ))
        story.append(PageBreak())
        
        # Executive summary
        story.extend(self._create_executive_summary(findings))
        story.append(PageBreak())
        
        # Findings by service
        story.extend(self._create_findings_section(findings))
        
        # Recommendations
        story.extend(self._create_recommendations_section(findings))
        
        # Build PDF
        doc.build(story)
        
        # Set restrictive file permissions (owner read/write only)
        try:
            os.chmod(self.output_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError as e:
            logger.warning(f"Could not set restrictive permissions on report: {e}")
        
        logger.info(f"Report generated: {self.output_path}")
        return str(self.output_path)
    
    def _create_title_page(
        self,
        findings: List[Finding],
        account_id: Optional[str],
        regions_scanned: Optional[List[str]],
        company_name: Optional[str],
    ) -> List:
        """Create the title page."""
        elements = []
        
        # Logo/Brand
        elements.append(Spacer(1, 2*inch))
        elements.append(Paragraph("CutCloudWaste", self.styles['Title']))
        elements.append(Paragraph("AWS Waste Audit Report", self.styles['CenterText']))
        elements.append(Spacer(1, 0.5*inch))
        
        # Horizontal line
        elements.append(HRFlowable(
            width="50%",
            thickness=2,
            color=self.BRAND_GREEN,
            spaceBefore=20,
            spaceAfter=20,
        ))
        
        # Summary stats
        total_savings = sum(f.estimated_monthly_savings or 0 for f in findings)
        elements.append(Paragraph(f"${total_savings:,.0f}/mo", self.styles['BigNumber']))
        elements.append(Paragraph("Identified Monthly Savings", self.styles['CenterText']))
        
        elements.append(Spacer(1, 0.5*inch))
        
        # Meta info
        meta_data = [
            ["Report Date", datetime.now().strftime("%B %d, %Y")],
        ]
        
        if company_name:
            meta_data.append(["Prepared For", company_name])
        
        if account_id:
            masked_account = f"****{account_id[-4:]}" if len(account_id) > 4 else "****"
            meta_data.append(["AWS Account", masked_account])
        
        if regions_scanned:
            meta_data.append(["Regions Scanned", str(len(regions_scanned))])
        
        meta_data.append(["Total Findings", str(len(findings))])
        
        meta_table = Table(meta_data, colWidths=[2*inch, 3*inch])
        meta_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('TEXTCOLOR', (0, 0), (-1, -1), self.BRAND_DARK),
            ('ALIGN', (0, 0), (0, -1), 'RIGHT'),
            ('ALIGN', (1, 0), (1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        
        elements.append(meta_table)
        
        return elements
    
    def _create_executive_summary(self, findings: List[Finding]) -> List:
        """Create executive summary section."""
        elements = []
        
        elements.append(Paragraph("Executive Summary", self.styles['SectionHeading']))
        
        # Calculate stats
        total_savings = sum(f.estimated_monthly_savings or 0 for f in findings)
        annual_savings = total_savings * 12
        
        findings_by_severity = {}
        for f in findings:
            sev = f.severity
            findings_by_severity[sev] = findings_by_severity.get(sev, 0) + 1
        
        findings_by_service = {}
        for f in findings:
            service = f.resource_type  # Fixed: use resource_type instead of service
            findings_by_service[service] = findings_by_service.get(service, 0) + 1
        
        # Summary paragraph
        elements.append(Paragraph(
            f"We analyzed your AWS infrastructure and identified <b>${total_savings:,.0f}</b> in "
            f"potential monthly savings (<b>${annual_savings:,.0f}/year</b>) across "
            f"<b>{len(findings)}</b> findings.",
            self.styles['BodyText']
        ))
        
        elements.append(Spacer(1, 0.25*inch))
        
        # Findings by severity
        elements.append(Paragraph("Findings by Severity", self.styles['SubHeading']))
        
        severity_data = [["Severity", "Count", "Monthly Savings"]]
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            count = findings_by_severity.get(sev, 0)
            if count > 0:
                sev_savings = sum(
                    f.estimated_monthly_savings or 0 
                    for f in findings if f.severity == sev
                )
                severity_data.append([sev.value, str(count), f"${sev_savings:,.0f}"])
        
        if len(severity_data) > 1:
            sev_table = Table(severity_data, colWidths=[2*inch, 1*inch, 2*inch])
            sev_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), self.BRAND_DARK),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
                ('GRID', (0, 0), (-1, -1), 0.5, self.BRAND_GRAY),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
            ]))
            elements.append(sev_table)
        
        elements.append(Spacer(1, 0.25*inch))
        
        # Findings by service
        elements.append(Paragraph("Findings by Service", self.styles['SubHeading']))
        
        service_data = [["Service", "Findings", "Monthly Savings"]]
        for service, count in sorted(findings_by_service.items(), key=lambda x: -x[1]):
            svc_savings = sum(
                f.estimated_monthly_savings or 0
                for f in findings if f.resource_type == service  # Fixed: use resource_type
            )
            service_data.append([service, str(count), f"${svc_savings:,.0f}"])
        
        svc_table = Table(service_data, colWidths=[2*inch, 1*inch, 2*inch])
        svc_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.BRAND_DARK),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
            ('GRID', (0, 0), (-1, -1), 0.5, self.BRAND_GRAY),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
        ]))
        elements.append(svc_table)
        
        return elements
    
    def _create_findings_section(self, findings: List[Finding]) -> List:
        """Create detailed findings section."""
        elements = []
        
        elements.append(Paragraph("Detailed Findings", self.styles['SectionHeading']))
        
        # Sort by savings (highest first)
        sorted_findings = sorted(
            findings,
            key=lambda f: f.estimated_monthly_savings or 0,
            reverse=True
        )
        
        for i, finding in enumerate(sorted_findings, 1):
            # Finding header
            severity_color = self.SEVERITY_COLORS.get(finding.severity, self.BRAND_GRAY)
            
            elements.append(Spacer(1, 0.15*inch))
            
            # Finding box
            finding_data = [[
                Paragraph(f"<b>#{i}</b> | {finding.resource_type}", self.styles['BodyText']),  # Fixed: use resource_type
                Paragraph(f"<b>${finding.estimated_monthly_savings or 0:,.0f}/mo</b>", self.styles['BodyText']),
            ]]
            
            header_table = Table(finding_data, colWidths=[4*inch, 2*inch])
            header_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f1f5f9')),
                ('TEXTCOLOR', (0, 0), (-1, -1), self.BRAND_DARK),
                ('ALIGN', (1, 0), (1, 0), 'RIGHT'),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('RIGHTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            elements.append(header_table)
            
            # Resource and issue
            elements.append(Paragraph(
                f"<b>Resource:</b> {finding.resource_id}",
                self.styles['BodyText']
            ))
            elements.append(Paragraph(
                f"<b>Issue:</b> {finding.issue}",
                self.styles['BodyText']
            ))
            elements.append(Paragraph(
                f"<b>Recommendation:</b> {finding.recommendation}",
                self.styles['BodyText']
            ))
            
            # Severity tag
            elements.append(Paragraph(
                f"<b>Severity:</b> {finding.severity.value}",
                self.styles['BodyText']
            ))
        
        return elements
    
    def _create_recommendations_section(self, findings: List[Finding]) -> List:
        """Create prioritized recommendations section."""
        elements = []
        
        elements.append(PageBreak())
        elements.append(Paragraph("Prioritized Action Plan", self.styles['SectionHeading']))
        
        elements.append(Paragraph(
            "Based on our analysis, here's a prioritized action plan to realize the identified savings:",
            self.styles['BodyText']
        ))
        
        # Group by severity, then by savings
        high_impact = [f for f in findings if (f.estimated_monthly_savings or 0) > 100]
        quick_wins = [f for f in findings if (f.estimated_monthly_savings or 0) <= 100 and f.severity in [Severity.HIGH, Severity.CRITICAL]]
        
        if high_impact:
            elements.append(Spacer(1, 0.15*inch))
            elements.append(Paragraph("🎯 High-Impact Items (>$100/mo each)", self.styles['SubHeading']))
            
            for i, f in enumerate(sorted(high_impact, key=lambda x: -(x.estimated_monthly_savings or 0))[:5], 1):
                elements.append(Paragraph(
                    f"{i}. <b>{f.resource_id}</b> - {f.recommendation} (${f.estimated_monthly_savings or 0:,.0f}/mo)",
                    self.styles['BodyText']
                ))
        
        if quick_wins:
            elements.append(Spacer(1, 0.15*inch))
            elements.append(Paragraph("⚡ Quick Wins", self.styles['SubHeading']))
            
            for i, f in enumerate(quick_wins[:5], 1):
                elements.append(Paragraph(
                    f"{i}. <b>{f.resource_id}</b> - {f.recommendation}",
                    self.styles['BodyText']
                ))
        
        # Next steps
        elements.append(Spacer(1, 0.25*inch))
        elements.append(Paragraph("Next Steps", self.styles['SubHeading']))
        elements.append(Paragraph(
            "1. Review the findings with your team",
            self.styles['BodyText']
        ))
        elements.append(Paragraph(
            "2. Prioritize based on your operational requirements",
            self.styles['BodyText']
        ))
        elements.append(Paragraph(
            "3. Implement changes during your next maintenance window",
            self.styles['BodyText']
        ))
        elements.append(Paragraph(
            "4. Monitor cost impact in AWS Cost Explorer",
            self.styles['BodyText']
        ))
        
        # CTA
        elements.append(Spacer(1, 0.5*inch))
        elements.append(HRFlowable(
            width="100%",
            thickness=1,
            color=self.BRAND_GRAY,
            spaceBefore=10,
            spaceAfter=10,
        ))
        elements.append(Paragraph(
            "<b>Need help implementing these recommendations?</b>",
            self.styles['CenterText']
        ))
        elements.append(Paragraph(
            "Reply to this email or contact us at Admin@CutCloudWaste.com",
            self.styles['CenterText']
        ))
        elements.append(Paragraph(
            "You only pay a percentage of verified savings — if we don't save you money, you don't pay.",
            self.styles['CenterText']
        ))
        
        return elements
